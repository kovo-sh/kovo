/**
 * Role-premise projection (layer `verify`): the ONE authoritative projection from the policy model's `rolePremises` to
 * kernel-bindable `IntraTenantRolePremise` entries, read by the live seam's host premises (`host-tenancy-helpers.ts`).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { DEFAULT_EFFECT_FIELD } from '../../core/ports/recorded-exchange.ts'
import { assertNever } from '../../run-status.ts'
import {
  canonicalLeadOperationKey,
  splitLeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import type { IntraTenantRolePremise } from '../../kernel/index.ts'
import { isPrivilegedRole } from '../../core/auth/persona-rank.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

export interface PolicyRolePremiseInput {
  readonly kind: 'whitebox_guard_premise' | 'sibling_handler_premise' | 'schema_role_annotation'
  readonly resource: string
  readonly operationHint: string
  readonly requiredRoles: readonly string[]
  readonly file: string
  readonly line: number
  readonly evidenceSummary: string
  /**
   * Sibling premise attested by `resolveVerifiedRolePremise` (a verified white-box guard on a different handler of the
   * same resource): the sibling group's guard is the resource-level policy, so it binds as the target's own guard even
   * when no role-defining effect is inferred (structural provenance, never resource-name vocabulary).
   */
  readonly siblingAttested?: boolean
  /** Sibling premise: the AST-attested role-defining mutation of the target handler (`Unit.mutatesRole`), never prose. */
  readonly mutatesRole?: boolean
  /** Sibling premise: the unguarded target handler the typed `mutatesRole` effect is attributed to. */
  readonly targetHandler?: string
}

/**
 * Role evidence of one premise: an `attested` role list (host/AST-attested, matched exactly) or a `pattern` guard text
 * (a role binds only when it appears as a whole token in that text). Neither arm ever defaults to a role the evidence
 * does not name. Every policy input today carries only prose guard evidence, so it projects to the `pattern` arm.
 */
type RoleEvidence =
  | { readonly kind: 'attested'; readonly roles: readonly string[] }
  | { readonly kind: 'pattern'; readonly text: string }

const TOKEN_BOUNDARY_RE = /[^a-z0-9]+/
/**
 * A guard role binds a static premise only when the host's one declared role ladder (`core/auth/persona-rank.ts`, a
 * nomination: the kernel orders roles from wire witnesses only) ranks it above the base tier (`guest` / `viewer` /
 * `member` and their aliases; `anon` is unranked). BL12 Trap 5 seal: this reads the FULL declared ladder, never the
 * persona `PersonaPrivilege` enum, so a functional mid-tier guard role outside that enum (`manager`, `billing`) stays
 * nominated. An opaque guard token the ladder does not rank (`permission`, `administrator`) binds nothing here and is
 * left to observed dynamic denial premises: nominating it would launder a guard-text word into a role (no second table).
 */
const isPrivilegedGuardRole = (role: string): boolean => isPrivilegedRole(role)

const norm = (s: string): string => s.trim().toLowerCase()

const roleEvidenceOf = (rp: PolicyRolePremiseInput): RoleEvidence => ({
  kind: 'pattern',
  text: rp.evidenceSummary,
})

/** Does the evidence name `role` (already normalized)? Exact attested membership, or a whole token of the guard text. */
function evidenceNamesRole(evidence: RoleEvidence, role: string): boolean {
  switch (evidence.kind) {
    case 'attested':
      return role !== '' && evidence.roles.some(r => norm(r) === role)
    case 'pattern':
      return role !== '' && evidence.text.toLowerCase().split(TOKEN_BOUNDARY_RE).includes(role)
    default:
      return assertNever(evidence)
  }
}

const isAsciiLetter = (c: string): boolean => c >= 'A' && c <= 'Z'
const hasWhitespace = (s: string): boolean => [...s].some(c => c.trim() === '')

/**
 * `METHOD /path[#opId]` route hint split by the canonical `splitLeadOperationKey`, or `null` for anything else
 * (free-text hints such as `delete team (deleteTeam)`, Socket.IO `socketio:` hints): an alphabetic method token and a
 * rooted, whitespace-free path. Shared by the premise projection and the lead rejection tap so both parse identically.
 */
export function routeHintParts(rawHint: string): { method: string; path: string } | null {
  const { method, path } = splitLeadOperationKey(rawHint)
  const upper = method.toUpperCase()
  const methodOk = upper !== '' && [...upper].every(isAsciiLetter)
  return methodOk && path.startsWith('/') && !hasWhitespace(path) ? { method: upper, path } : null
}

/**
 * Canonical operation key of one policy hint, minted by the ONE lead-operation-key primitive
 * (`canonicalLeadOperationKey`): REST path templates normalized and a multiplexed protocol opId (`#gql:` /
 * `#next-action:` / `#ns:`) kept. A bare white-box `#opName` (e.g. a GraphQL operation on a shared mount) is re-attached
 * verbatim so a premise never widens to every sibling operation; non-route hints stay verbatim.
 */
export function canonicalizePremiseOpKey(rawHint: string): string {
  const parts = routeHintParts(rawHint)
  if (!parts) return rawHint.trim()
  const minted = canonicalLeadOperationKey(parts.method, parts.path)
  const hashIdx = parts.path.indexOf('#')
  return splitOperationSuffix(parts.path).opId || hashIdx < 0
    ? minted
    : `${minted}${parts.path.slice(hashIdx)}`
}

/** Read operation (replay-safe read method or a GraphQL query): sibling premises never bind one. */
function isReadOperationKey(operationKey: string): boolean {
  const { method, path } = splitLeadOperationKey(operationKey)
  return isReplaySafeReadMethod(method) || path.toLowerCase().includes('#gql:query:')
}

/**
 * Convert policy-model premises into kernel-valid `IntraTenantRolePremise` entries. C4-P1: only an explicit privileged
 * role literally in the target handler's own guard evidence binds a `scope: 'target'` guard. C72: a sibling premise
 * yields a `role_change` mutation and (C21) a `scope: 'sibling'` lattice guard ONLY when the extractor typed its target
 * handler as a role-defining mutation (`mutatesRole` on `targetHandler`); handler or route prose never infers an effect,
 * so a wire-observed readback effect is never shadowed by an English guess. Roles never default. Target guards and schema
 * annotations (SDL / OpenAPI) name the operation itself, so they bind reads too; sibling premises never bind a read.
 */
export function buildHostRolePremisesFromPolicy(
  rolePremises: readonly PolicyRolePremiseInput[],
): IntraTenantRolePremise[] {
  const out: IntraTenantRolePremise[] = []
  for (const rp of rolePremises) {
    const requiredRole = rp.requiredRoles.map(norm).filter(isPrivilegedGuardRole).at(-1) ?? '' // any-of list: LEAST privileged
    if (!isPrivilegedGuardRole(requiredRole)) continue
    const operationKey = canonicalizePremiseOpKey(rp.operationHint),
      guardPattern = rp.evidenceSummary
    const base = {
      hostVerified: attestHostVerifiedPremise('role_premise'),
      operationKey,
      requiredRole,
    }
    const namesRole = evidenceNamesRole(roleEvidenceOf(rp), requiredRole)
    if (rp.kind === 'whitebox_guard_premise' && namesRole) {
      out.push({
        kind: 'whitebox_guard',
        ...base,
        file: rp.file,
        line: rp.line,
        symbol: rp.resource,
        guardPattern,
        scope: 'target',
      })
    } else if (rp.kind === 'schema_role_annotation' && namesRole && rp.file.trim() && rp.line > 0) {
      out.push({
        kind: 'schema_role_annotation',
        ...base,
        schemaRef: `${rp.file}:${rp.line}`,
        operationRef: operationKey,
        annotation: guardPattern,
      })
    }
    if (rp.kind !== 'sibling_handler_premise' || isReadOperationKey(operationKey)) continue
    const effectKind =
      rp.mutatesRole === true && (rp.targetHandler ?? '').trim() !== '' ? 'role_change' : null
    if (effectKind)
      out.push({
        kind: 'role_defining_mutation',
        ...base,
        effectKind,
        changedField: DEFAULT_EFFECT_FIELD[effectKind],
      })
    const sited = rp.line > 0 && rp.file.trim() !== '' && rp.resource.trim() !== '' && namesRole
    if (effectKind && sited) {
      out.push({
        kind: 'whitebox_guard',
        ...base,
        file: rp.file,
        line: rp.line,
        symbol: rp.resource,
        guardPattern,
        scope: 'sibling',
        effectKind,
      })
    } else if (!effectKind && rp.siblingAttested === true && sited) {
      // Attested sibling group on a resource with no role-defining effect: its guard binds at the target's own handler.
      out.push({
        kind: 'whitebox_guard',
        ...base,
        file: rp.file,
        line: rp.line,
        symbol: rp.resource,
        guardPattern,
        scope: 'target',
      })
    }
  }
  return out
}

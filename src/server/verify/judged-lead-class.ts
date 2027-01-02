/**
 * The registered class a Tier 2 record is reported as, and its CWE: what a Tier 1 finding of its class reports, so a
 * CWE-keyed reader never drops a judged lead and its CVSS profile is the one Tier 1 scores with. That is the class's own
 * `src/vuln-taxonomy.ts` entry, else the entry of the class its proof settles as.
 * A route states that class on its own row (`kernelVulnClass`); every other name the host seals has a case here.
 */
import { assertNever } from '../../shared/run-status.ts'
import { lookupVulnTaxonomy } from '../../vuln-taxonomy.ts'
import type { CausalProofFamily } from '../kernel/index.ts'
import type { ProtocolStateOracleId } from '../kernel/oracles/protocol-state-helpers.ts'
import type { V8OracleFamilyId } from '../oracle-spec.ts'
import type { ProveSettlementKind } from './coding-prove/oracle-spec-compile.ts'
import type { GeneratedRouteName } from './coding-prove/oracles/generated-oracle-specs.ts'
import { routesOfLabel } from './coding-prove/prove-oracle-routing.ts'
import {
  settledQuestionOf,
  type SettledQuestion,
} from './policy-corroboration/verdict-facts-shared.ts'
import type { KisKernelFamily } from './replay/kernel-input-snapshot.ts'
import type { KisScenarioFamily } from './replay/kis-extended-capsules.ts'

type CweId = `CWE-${number}`

/** Every kernel family the host seals a rejected round under, which is the class its lead is stored as. */
export type SealedFamily =
  | CausalProofFamily
  | ProtocolStateOracleId
  | V8OracleFamilyId
  // A terminal call is sealed under its claim's own route name.
  | Exclude<KisScenarioFamily, 'terminal'>
  | KisKernelFamily
  | 'matrix_sweep'

/** The families no route row answers for: a new one without a case below is a `tsc` error. */
type RowlessFamily = Exclude<
  SealedFamily,
  GeneratedRouteName | Exclude<ProveSettlementKind, ProtocolStateOracleId>
>

/** The CWE of a claim no registry names, from the question its review argued. */
function cweOfQuestion({ kind }: SettledQuestion): CweId {
  switch (kind) {
    case 'access_control':
    case 'credential_check':
      return 'CWE-284'
    case 'defect':
      return 'CWE-20'
    default:
      return assertNever(kind, 'SettledQuestion')
  }
}

const taxonomyIdOf = (name: string): string | null => lookupVulnTaxonomy(name)?.id ?? null

/** A class with its own taxonomy entry, a route's name or sealed name; `null`: a name no registry knows. */
function registeredClassOf(name: string): string | null {
  const own = taxonomyIdOf(name)
  if (own !== null) return own
  const [settled] = routesOfLabel(name).flatMap(
    r => taxonomyIdOf(r.canonical) ?? taxonomyIdOf(r.kernelVulnClass) ?? [],
  )
  return settled ?? null
}

/** The taxonomy id `vulnClass` (an open string, as `verification_leads` stores it) settles as; `null`: none. */
export function settledClassOf(vulnClass: string): string | null {
  const stored = vulnClass.trim().toLowerCase()
  const family = stored as RowlessFamily
  switch (family) {
    case 'tenancy_canary':
    case 'tenancy_numeric_delta':
    case 'flow_canary':
    case 'matrix_sweep':
      return 'bola'
    case 'same_tenant_refused_then_done':
    case 'self_role_grant':
    case 'repeated_transition':
    case 'small_domain_transition':
      return 'bfla'
    case 'exported_artifact_read':
    // A row of an older run, sealed before each protocol route had its own name.
    case 'protocol_state':
      return 'auth_bypass'
    case 'blind_exec':
      return 'command_injection'
    case 'dual_tenant_abac':
    case 'temporal_revocation':
    case 'cryptographic_scope_replay':
    case 'cross_surface_pivot':
    case 'parser_cache_differential':
      return family
    default:
      // Not `assertNever`: the stored name is open, and a throw would lose the run's whole export.
      family satisfies never
      return registeredClassOf(stored)
  }
}

/** Whether `vulnClass` reports as access to another user's object: a class the actor's own record rules out. */
export const isCrossUserClass = (vulnClass: string): boolean =>
  cweOfJudgedClass(vulnClass) === cweOfJudgedClass('bola')

/** Canonical CWE of `vulnClass`; a name no registry knows takes the CWE of the question its review argued. */
export const cweOfJudgedClass = (vulnClass: string): string =>
  lookupVulnTaxonomy(settledClassOf(vulnClass))?.canonicalCwe ??
  cweOfQuestion(settledQuestionOf(vulnClass.trim().toLowerCase()))

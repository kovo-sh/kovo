/**
 * The CWE a Tier 2 record is exported under: what a Tier 1 finding of its class reports, so a CWE-keyed reader never drops
 * a judged lead. That is the class's own `src/vuln-taxonomy.ts` entry, else the entry of the class its proof settles as.
 * A route states that class on its own row (`kernelVulnClass`); every other name the host seals has a case here.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { lookupVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import type { CausalProofFamily } from '../../kernel/index.ts'
import type { ProtocolStateOracleId } from '../../kernel/oracles/protocol-state-helpers.ts'
import type { V8OracleFamilyId } from '../../oracle-spec.ts'
import type { ProveSettlementKind } from '../../verify/coding-prove/oracle-spec-compile.ts'
import type { GeneratedRouteName } from '../../verify/coding-prove/oracles/generated-oracle-specs.ts'
import { routesOfLabel } from '../../verify/coding-prove/prove-oracle-routing.ts'
import {
  settledQuestionOf,
  type SettledQuestion,
} from '../../verify/policy-corroboration/verdict-facts-shared.ts'
import type { KisKernelFamily } from '../../verify/replay/kernel-input-snapshot.ts'
import type { KisScenarioFamily } from '../../verify/replay/kis-extended-capsules.ts'

type CweId = `CWE-${number}`

/** Every kernel family the host seals a rejected round under, which is the class its lead is stored as. */
export type SealedFamily =
  | CausalProofFamily
  | ProtocolStateOracleId
  | V8OracleFamilyId
  | KisScenarioFamily
  | KisKernelFamily
  | 'matrix_sweep'

/** The families no route row answers for: a new one without a case below is a `tsc` error. */
type RowlessFamily = Exclude<SealedFamily, GeneratedRouteName | ProveSettlementKind>

/** The CWE of a claim no registry names, from the question its review argued. */
function cweOfQuestion({ kind }: SettledQuestion): CweId {
  switch (kind) {
    case 'access_control':
      return 'CWE-284'
    case 'defect':
      return 'CWE-20'
    default:
      return assertNever(kind, 'SettledQuestion')
  }
}

const taxonomyCweOf = (name: string): string | null =>
  lookupVulnTaxonomy(name)?.canonicalCwe ?? null

/** A class with its own taxonomy entry, a route's name or sealed name, else a name no route owns (stored as called). */
function cweOfRegisteredClass(name: string): string {
  const own = taxonomyCweOf(name)
  if (own !== null) return own
  const [settled] = routesOfLabel(name).flatMap(
    r => taxonomyCweOf(r.canonical) ?? taxonomyCweOf(r.kernelVulnClass) ?? [],
  )
  return settled ?? cweOfQuestion(settledQuestionOf(name))
}

/** `vulnClass`: as `verification_leads` stores it, which is an open string. */
export function cweOfJudgedClass(vulnClass: string): string {
  const stored = vulnClass.trim().toLowerCase()
  const family = stored as RowlessFamily
  switch (family) {
    case 'tenancy_canary':
    case 'tenancy_numeric_delta':
    case 'flow_canary':
    case 'matrix_sweep':
    case 'dual_tenant_abac':
    case 'stream_wire_event':
      return 'CWE-639'
    case 'same_tenant_refused_then_done':
    case 'repeated_transition':
    case 'small_domain_transition':
      return 'CWE-285'
    case 'exported_artifact_read':
    case 'step_up_bypass':
      return 'CWE-287'
    case 'temporal_revocation':
      return 'CWE-613'
    case 'jwt_oauth_bypass':
    case 'cryptographic_scope_replay':
      return 'CWE-347'
    case 'csrf_bypass':
      return 'CWE-352'
    case 'blind_exec':
      return 'CWE-78'
    case 'cross_surface_pivot':
      return 'CWE-918'
    case 'parser_cache_differential':
      return 'CWE-444'
    case 'authority_twin_mass_assign':
      return 'CWE-915'
    case 'serial_twin_race':
    case 'mixed_op_race':
      return 'CWE-362'
    case 'prerequisite_omission':
      return 'CWE-840'
    default:
      // Not `assertNever`: the stored name is open, and a throw would lose the run's whole export.
      family satisfies never
      return cweOfRegisteredClass(stored)
  }
}

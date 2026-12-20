/**
 * Deterministic aggregation of the per-oracle reject-code registries. `reject-lattice.ts` and
 * `refuted-reject-codes.ts` merge their tables from here; a new oracle family adds one module and one line below.
 * Pure, synchronous, no I/O. Load fails closed (throws) if any code is registered twice, because a duplicate would make
 * its classification depend on merge order.
 */
import { ANTI_ABUSE_REJECT_CODES } from './anti-abuse.ts'
import { APP_STATED_LIMITS_REJECT_CODES } from './app-stated-limits.ts'
import {
  AUTH_STATE_MACHINE_REJECT_CODES,
  AUTH_STATE_MACHINE_RETRY_DISPOSITIONS,
} from './auth-state-machine.ts'
import { BLIND_EXEC_REJECT_CODES } from './blind-exec.ts'
import { BROWSER_CLICKJACKING_REJECT_CODES } from './browser-clickjacking.ts'
import { BROWSER_CSRF_REJECT_CODES } from './browser-csrf.ts'
import { BROWSER_SSO_REJECT_CODES } from './browser-sso.ts'
import { BROWSER_REJECT_CODES } from './browser.ts'
import { CAUSAL_GRANT_REJECT_CODES } from './causal-grant.ts'
import { CAUSAL_PROOF_REJECT_CODES } from './causal-proof.ts'
import { CAUSAL_VISIBILITY_REJECT_CODES } from './causal-visibility.ts'
import { COMPUTE_EXPR_REJECT_CODES } from './compute-expr.ts'
import { CRYPTO_SCOPE_REPLAY_REJECT_CODES } from './crypto-scope-replay.ts'
import { CONSERVATION_REJECT_CODES, CONSERVATION_RETRY_DISPOSITIONS } from './conservation.ts'
import { DB_ROW_DIFF_REJECT_CODES } from './db-row-diff.ts'
import { FILE_BOUNDARY_REJECT_CODES } from './file-boundary.ts'
import { HEADER_CONTRACT_REJECT_CODES } from './header-contract.ts'
import { HOST_REJECT_CODES, HOST_RETRY_DISPOSITIONS } from './host.ts'
import { IDENTITY_BINDING_REJECT_CODES } from './identity-binding.ts'
import { KERNEL_SUPPORT_REJECT_CODES } from './kernel-support.ts'
import { MISSING_AUTHENTICATION_REJECT_CODES } from './missing-authentication.ts'
import { OOB_REJECT_CODES } from './oob.ts'
import { EGRESS_EXFIL_REJECT_CODES } from './outbound-canary.ts'
import { PROTOCOL_STATE_REJECT_CODES } from './protocol-state.ts'
import { QUERY_DIFFERENTIAL_REJECT_CODES } from './query-differential.ts'
import { RBAC_REJECT_CODES } from './rbac.ts'
import { SCA_REJECT_CODES } from './sca.ts'
import { SELF_ROLE_GRANT_REJECT_CODES } from './self-role-grant.ts'
import { SHARED_REJECT_CODES, SHARED_RETRY_DISPOSITIONS } from './shared.ts'
import { SIGNED_URL_REJECT_CODES } from './signed-url.ts'
import { TEMPORAL_REVOCATION_REJECT_CODES } from './temporal-revocation.ts'
import { AGGREGATE_COUNT_REJECT_CODES } from './tenancy-canary.ts'
import { TENANCY_REJECT_CODES, TENANCY_RETRY_DISPOSITIONS } from './tenancy.ts'
import { TIMING_DOSE_REJECT_CODES } from './timing-dose.ts'
import type {
  CoachedRetryDisposition,
  OracleRejectCodes,
  RejectCodeTable,
  RetryDispositionRegistry,
} from './types.ts'
import { UNIVERSAL_IMPACT_REJECT_CODES } from './universal-impact.ts'
import { XFF_RATELIMIT_REJECT_CODES } from './xff-ratelimit.ts'

const TABLES: readonly RejectCodeTable[] = ['kernel', 'host', 'refuted']

/** Throws unless registry ids are unique and every code appears in exactly one table of exactly one registry. */
export function assertRejectCodeRegistriesDisjoint(registries: readonly OracleRejectCodes[]): void {
  const ids = new Set<string>()
  const owner = new Map<string, string>()
  const dups: string[] = []
  for (const r of registries) {
    if (ids.has(r.registry)) dups.push(`registry id ${r.registry}`)
    ids.add(r.registry)
    for (const table of TABLES) {
      for (const code of Object.keys(r[table])) {
        const at = `${r.registry}.${table}`
        const prior = owner.get(code)
        if (prior !== undefined) dups.push(`${code} (${prior}, ${at})`)
        else owner.set(code, at)
      }
    }
  }
  if (dups.length > 0) throw new Error(`reject-code registries overlap: ${dups.join('; ')}`)
}

/** Every registry, in fixed id order (the merge order; disjointness makes it observationally irrelevant). */
export const ORACLE_REJECT_CODE_REGISTRIES: readonly OracleRejectCodes[] = Object.freeze([
  ANTI_ABUSE_REJECT_CODES,
  APP_STATED_LIMITS_REJECT_CODES,
  AUTH_STATE_MACHINE_REJECT_CODES,
  BLIND_EXEC_REJECT_CODES,
  BROWSER_REJECT_CODES,
  BROWSER_CLICKJACKING_REJECT_CODES,
  BROWSER_CSRF_REJECT_CODES,
  BROWSER_SSO_REJECT_CODES,
  CAUSAL_GRANT_REJECT_CODES,
  CAUSAL_PROOF_REJECT_CODES,
  CAUSAL_VISIBILITY_REJECT_CODES,
  COMPUTE_EXPR_REJECT_CODES,
  CONSERVATION_REJECT_CODES,
  CRYPTO_SCOPE_REPLAY_REJECT_CODES,
  DB_ROW_DIFF_REJECT_CODES,
  FILE_BOUNDARY_REJECT_CODES,
  HEADER_CONTRACT_REJECT_CODES,
  HOST_REJECT_CODES,
  IDENTITY_BINDING_REJECT_CODES,
  KERNEL_SUPPORT_REJECT_CODES,
  MISSING_AUTHENTICATION_REJECT_CODES,
  OOB_REJECT_CODES,
  EGRESS_EXFIL_REJECT_CODES,
  PROTOCOL_STATE_REJECT_CODES,
  QUERY_DIFFERENTIAL_REJECT_CODES,
  RBAC_REJECT_CODES,
  SCA_REJECT_CODES,
  SELF_ROLE_GRANT_REJECT_CODES,
  SHARED_REJECT_CODES,
  SIGNED_URL_REJECT_CODES,
  TEMPORAL_REVOCATION_REJECT_CODES,
  TENANCY_REJECT_CODES,
  AGGREGATE_COUNT_REJECT_CODES,
  TIMING_DOSE_REJECT_CODES,
  UNIVERSAL_IMPACT_REJECT_CODES,
  XFF_RATELIMIT_REJECT_CODES,
])

assertRejectCodeRegistriesDisjoint(ORACLE_REJECT_CODE_REGISTRIES)

/** One lattice table merged across every registry (frozen; keys in registry order, then module order). */
export function mergeRejectCodeTable<T extends RejectCodeTable>(table: T): OracleRejectCodes[T] {
  const entries = ORACLE_REJECT_CODE_REGISTRIES.flatMap(r => Object.entries(r[table]))
  return Object.freeze(Object.fromEntries(entries)) as OracleRejectCodes[T]
}

/** C74 M7: every registry's declared retry dispositions, in fixed id order; any other code coaches by class. */
const RETRY_DISPOSITION_REGISTRIES: readonly RetryDispositionRegistry[] = Object.freeze([
  AUTH_STATE_MACHINE_RETRY_DISPOSITIONS,
  CONSERVATION_RETRY_DISPOSITIONS,
  HOST_RETRY_DISPOSITIONS,
  SHARED_RETRY_DISPOSITIONS,
  TENANCY_RETRY_DISPOSITIONS,
])

/** The merged retry-disposition table (frozen); throws when a code declares a disposition in two registries. */
export function mergeRetryDispositions(): Readonly<Record<string, CoachedRetryDisposition>> {
  const owner = new Map<string, string>()
  const dups: string[] = []
  for (const r of RETRY_DISPOSITION_REGISTRIES) {
    for (const code of Object.keys(r.codes)) {
      const prior = owner.get(code)
      if (prior !== undefined) dups.push(`${code} (${prior}, ${r.registry})`)
      else owner.set(code, r.registry)
    }
  }
  if (dups.length > 0) throw new Error(`retry dispositions overlap: ${dups.join('; ')}`)
  return Object.freeze(
    Object.fromEntries(RETRY_DISPOSITION_REGISTRIES.flatMap(r => Object.entries(r.codes))),
  )
}

/**
 * Reject witness facts of the protocol-custody, session-cookie, control-leg and budget gaps (`layer: verify`, types only).
 * Arms of the closed `RoundRejectFacts` union (`prove-reject-facts-union.ts`).
 */
import type { JwtOauthBypassCausalRequest } from '../../kernel/index.ts'
import type { ProtocolStateOracleRequest } from '../../kernel/oracles/protocol-state.ts'
import type { BrokerCircuitGap } from '../../core/coverage/broker-circuit-outcome.ts'
import type { CausalSlotRefusal } from './prove-causal-slot-resolver.ts'
import type { SettlementPhaseEndedGap } from './prove-settlement-clock.ts'

/**
 * The restricted-field premise slot the kernel refused as `restricted_premise_missing`, by what the host recorded for each
 * source that can fill it. No control arm fills it: a denied read or write is not a premise the kernel takes.
 */
export interface RestrictedPremiseSubGap {
  readonly gap: 'restricted_premise_missing'
  /** The write the premise must name: method + path template. */
  readonly operation: string
  /** The restricted field's path in that write's body. */
  readonly fieldPath: readonly string[]
  /** The round's OpenAPI / Swagger document: none read, read without custody, or read but not restricting the field. */
  readonly schemaDocument: 'not_recorded' | 'custody_broken' | 'not_restricting'
  /** `params.restrictionAnchor` + `params.restriction`: none given, unparsable, or a line that proves no restriction. */
  readonly sourceCitation: 'absent' | 'malformed' | 'not_restricting'
}

/** The 10 closed protocol-custody sub-gaps a resolved `protocol_state` sub-oracle's round can leave open. */
export type ResolvedProtocolCustodySubGap =
  | RestrictedPremiseSubGap
  | { readonly gap: 'role_arm_missing'; readonly role: string }
  | { readonly gap: 'mint_missing'; readonly kinds: readonly string[] }
  | { readonly gap: 'param_missing'; readonly name: string }
  | { readonly gap: 'param_malformed'; readonly name: string }
  | { readonly gap: 'token_custody' }
  | {
      readonly gap: 'arm_target_mismatch'
      readonly role: string
      readonly expected: string
      readonly observed: string
    }
  | { readonly gap: 'arm_order'; readonly early: string; readonly late: string }
  | { readonly gap: 'credential_unbound'; readonly persona: string }
  /** Several probe-operation `csrf_bypass` controls no single causal receipt resolves (`prove-csrf-control-selection.ts`). */
  | { readonly gap: 'ambiguous_csrf_control'; readonly refusal: CausalSlotRefusal['kind'] }

/**
 * A `protocol_state` settlement sub-oracle: a legacy kernel `ProtocolStateOracleRequest` arm, or (P2-2B-2) the
 * `jwt_oauth_bypass` family the causal kernel settles alone (`evaluateCausalProof`, no legacy sub-oracle).
 */
export type ProtocolSubOracle =
  | ProtocolStateOracleRequest['oracle']
  | JwtOauthBypassCausalRequest['family']

/** A protocol-custody sub-gap and the sub-oracle whose round left it open. */
export interface ProtocolCustodyGapFacts {
  readonly kind: 'protocol_custody_gap'
  readonly subOracle: ProtocolSubOracle
  readonly subGap: ResolvedProtocolCustodySubGap
}

/** A forged cross-site request whose victim page held no session cookie the kernel can judge. */
export interface SessionCookieCustodyGapFacts {
  readonly kind: 'session_cookie_custody_gap'
  /** Whether the probe's page was opened as a signed-in user (`false`: an anonymous page). */
  readonly probeSignedIn: boolean
  /** The page's cookies whose `SameSite` the host read off their own `Set-Cookie`. */
  readonly attestedCookies: number
}

/** A missing control leg, the registered budget / timing boundary the round hit, the settlement clock's end, or an open circuit. */
type ControlOrBudgetGap =
  | { readonly gap: 'missing_leg'; readonly leg: 'anon' | 'outsider' | 'control' }
  | {
      readonly gap: 'budget_exhausted'
      readonly ceiling: string
      readonly used: number
      readonly limit: number
    }
  | { readonly gap: 'timing_window'; readonly windowMs: number; readonly observedMs: number }
  | SettlementPhaseEndedGap
  | BrokerCircuitGap

export interface ControlOrBudgetGapFacts {
  readonly kind: 'control_or_budget_gap'
  readonly gap: ControlOrBudgetGap
}

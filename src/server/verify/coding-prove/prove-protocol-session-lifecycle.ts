/**
 * C104a session-lifecycle `protocol_state` shapers (`layer: verify`): the `forced_session_invalidation` and
 * `credential_redemption` kernel requests, built from a round's role-tagged host-recorded exchanges. The host supplies
 * only attested facts (principal + credential fingerprint per arm, sealed order stamps, the declared privilege tier of
 * the probe's persona, the complete round transcript); every judgement stays with the pure kernel evaluators in
 * `kernel/oracles/protocol-state-reauth.ts`. A missing required arm shapes nothing (`null`), so the
 * settlement names the choreography gap instead of a kernel miss.
 */
import type {
  ProtocolReadArm,
  ProtocolStateOracleRequest,
  SessionActorTier,
} from '../../kernel/oracles/protocol-state.ts'
import { assertNever } from '../../run-status.ts'
import type { NonAuthzCustodyRequest } from '../inline/non-authz-dispatch.ts'
import type { DeclaredPersonaPrivilege } from './prove-persona-privilege.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  type SessionLifecycleRunCustody,
  sealRedeemedTokenLeafPath,
  unsealedRedemptionGap,
} from './prove-session-lifecycle-custody.ts'

export type SessionLifecycleOracle = Extract<
  ProtocolStateOracleRequest['oracle'],
  'forced_session_invalidation' | 'credential_redemption'
>

/** The round facts a session-lifecycle shaper reads (closures over the settlement's host custody). */
export interface SessionLifecycleRound {
  /** First exchange tagged with `role` or one of its registry synonyms. */
  readonly first: (role: string) => RecordedRoundExchange | undefined
  /** The kernel arm of one recorded exchange (attested principal, credential fingerprint, host spans). */
  readonly armOf: (ex: RecordedRoundExchange) => ProtocolReadArm
  readonly exchanges: readonly RecordedRoundExchange[]
  /** Declared privilege tier of a configured persona id. */
  readonly privilegeOf: (persona: string) => DeclaredPersonaPrivilege
  /** A JSON-path settlement param (`[]` when absent; malformed throws the settlement's param error). */
  readonly pathParam: (key: string) => readonly string[]
  /** Run + round host custody the redeemed token leaf is sealed to (`prove-session-lifecycle-custody.ts`). */
  readonly custody: SessionLifecycleRunCustody
}

export interface ShapedSessionLifecycle {
  readonly request: NonAuthzCustodyRequest
  readonly cited: readonly (RecordedRoundExchange | undefined)[]
  readonly vulnClass: string
}

/** A host custody gap named before the kernel runs (a `credential_redemption` chain outside its sealed run/round/origin). */
export interface SessionLifecycleGap {
  readonly gap: string
  readonly reasonCode: 'missing_protocol_state_custody'
  readonly subGap: null
}

const FSI_ROLES = [
  'controlAliveBefore',
  'victimAliveBefore',
  'probe',
  'victimAfter',
  'controlAfter',
] as const
const CR_ROLES = [
  'actorBaselineDenied',
  'anonControl',
  'leakWrite',
  'wrongSecretControl',
  'redeem',
  'ownRedeem',
  'ownProbe',
  'probe',
] as const

/** Only a declared anonymous or member-tier persona is an attested non-elevated actor (undeclared fails closed). */
function actorTierOf(privilege: DeclaredPersonaPrivilege): SessionActorTier {
  switch (privilege) {
    case 'anon':
      return 'credential_free'
    case 'low':
      return 'low'
    case 'privileged':
    case 'undeclared':
      return 'unattested'
    default:
      return assertNever(privilege, 'DeclaredPersonaPrivilege')
  }
}

/**
 * Shape the sub-oracle's kernel request; `null` when a required arm is missing, a {@link SessionLifecycleGap} when a
 * `credential_redemption` chain arm breaks the redeemed token leaf's `(run, round, origin)` seal.
 */
export function shapeSessionLifecycle(
  oracle: SessionLifecycleOracle,
  round: SessionLifecycleRound,
): ShapedSessionLifecycle | SessionLifecycleGap | null {
  const arm = (role: string): ProtocolReadArm | null => {
    const ex = round.first(role)
    return ex ? round.armOf(ex) : null
  }
  const transcript = round.exchanges.map(round.armOf)
  const wrap = (input: ProtocolStateOracleRequest): NonAuthzCustodyRequest => ({
    family: 'protocol_state',
    input,
  })
  switch (oracle) {
    case 'forced_session_invalidation': {
      const probe = round.first('probe')
      if (!probe || FSI_ROLES.some(r => round.first(r) === undefined)) return null
      const input = {
        controlAliveBefore: arm('controlAliveBefore'),
        victimAliveBefore: arm('victimAliveBefore'),
        probe: arm('probe'),
        victimAfter: arm('victimAfter'),
        controlAfter: arm('controlAfter'),
        actorBaseline: arm('actorBaselineDenied'),
        actorTier: actorTierOf(round.privilegeOf(probe.actorPersona)),
        transcript,
      }
      const cited = [...FSI_ROLES, 'actorBaselineDenied'].map(r => round.first(r))
      return { request: wrap({ oracle, input }), cited, vulnClass: 'auth_bypass' }
    }
    case 'credential_redemption': {
      const leakWrite = round.first('leakWrite')
      const chain = CR_ROLES.flatMap(role => {
        const exchange = round.first(role)
        return exchange ? [{ role, exchange }] : []
      })
      if (!leakWrite || chain.length !== CR_ROLES.length) return null
      const leaf = sealRedeemedTokenLeafPath(
        round.custody,
        leakWrite,
        chain,
        round.pathParam('secretLeafPath'),
      )
      if (leaf.kind === 'unsealed') {
        const gap = unsealedRedemptionGap(leaf)
        return { gap, reasonCode: 'missing_protocol_state_custody', subGap: null }
      }
      const input = {
        secretLeafPath: leaf.redeemedTokenLeafPath,
        credentialPath: round.pathParam('credentialPath'),
        actorBaselineDenied: arm('actorBaselineDenied'),
        anonControl: arm('anonControl'),
        leakWrite: arm('leakWrite'),
        wrongSecretControl: arm('wrongSecretControl'),
        redeem: arm('redeem'),
        probe: arm('probe'),
        ownRedeem: arm('ownRedeem'),
        ownProbe: arm('ownProbe'),
        transcript,
      }
      return {
        request: wrap({ oracle, input }),
        cited: CR_ROLES.map(r => round.first(r)),
        vulnClass: 'auth_bypass',
      }
    }
    default:
      return assertNever(oracle, 'session lifecycle sub-oracle')
  }
}

/**
 * C104a session-lifecycle `protocol_state` shapers (`layer: verify`): the `forced_session_invalidation` and
 * `credential_redemption` kernel requests, built from a round's role-bound host-recorded exchanges: each arm is its
 * role's causal receipt (`causalRoleReceipts`, the tag-free causal slot resolver over the role's bindings), and a role
 * whose bindings do not resolve to one receipt is a named gap, never "the first tagged wins". The host supplies
 * only attested facts (principal + credential fingerprint per arm, sealed order stamps, the declared privilege tier of
 * the probe's persona, the complete round transcript, and the `credential_redemption` secret / credential leaf paths
 * read off the wire when the script declares none, and its untagged leak / redemption arms derived off the wire from
 * the bound `ownProbe`: `prove-redemption-leaf-paths.ts`, zero or several candidates refuse); every judgement stays with the pure kernel evaluators in
 * `kernel/oracles/protocol-state-reauth.ts`. A missing required arm shapes nothing (`null`), so the
 * settlement names the choreography gap instead of a kernel miss.
 */
import type {
  ProtocolReadArm,
  ProtocolStateOracleRequest,
  SessionActorTier,
} from '../../kernel/oracles/protocol-state.ts'
import { assertNever } from '../../run-status.ts'
import type { ProtocolCustodyRequest } from '../inline/non-authz-dispatch.ts'
import type { OracleModeSpec } from './oracle-spec-compile.ts'
import { causalRoleReceiptGap, causalRoleReceipts } from './prove-exchange-views.ts'
import type { DeclaredPersonaPrivilege } from './prove-persona-privilege.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  REDEMPTION_LINEAGE_ROLES,
  type RedemptionLineageRole,
  redemptionLeafPathsOf,
  redemptionLineageGap,
  redemptionLineageOf,
  redemptionPathGap,
} from './prove-redemption-leaf-paths.ts'
import { sameTarget } from './prove-sealed-round-facts.ts'
import {
  type RedemptionChainArm,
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
  /** The sub-oracle's registry contract: its roles and their synonyms. */
  readonly contract: OracleModeSpec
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
  readonly request: ProtocolCustodyRequest
  readonly cited: readonly (RecordedRoundExchange | undefined)[]
  readonly probe: RecordedRoundExchange
  readonly vulnClass: string
}

/**
 * A host custody gap named before the kernel runs: a role binding without one causal receipt, or a
 * `credential_redemption` chain outside its sealed run/round/origin.
 */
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

const isLineageRole = (role: string): role is RedemptionLineageRole =>
  (REDEMPTION_LINEAGE_ROLES as readonly string[]).includes(role)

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

const ROLES_OF: Readonly<Record<SessionLifecycleOracle, readonly string[]>> = {
  forced_session_invalidation: [...FSI_ROLES, 'controlAliveBeforeSecond', 'actorBaselineDenied'],
  credential_redemption: CR_ROLES,
}

/**
 * The victim's LAST read of its alive-check request before the probe, whatever it answered. The host may send its own
 * pre-probe controls after the bound read and then re-read (`post_control_reread`), so the kernel window opens at that
 * later witness: a control before it cannot be what ended a session the re-read still served, and a re-read the target
 * denied is judged as such.
 */
function lastAliveReadOf(
  exchanges: readonly RecordedRoundExchange[],
  bound: RecordedRoundExchange,
  probe: RecordedRoundExchange,
): RecordedRoundExchange {
  const again = exchanges.findLast(
    e =>
      e.seq > bound.seq &&
      e.seq < probe.seq &&
      e.actorPersona === bound.actorPersona &&
      sameTarget(e, bound) &&
      (e.requestBody ?? '') === (bound.requestBody ?? ''),
  )
  return again ?? bound
}

/**
 * Shape the sub-oracle's kernel request; `null` when a required arm is missing, a {@link SessionLifecycleGap} when a
 * role's bindings do not resolve to one causal receipt or a `credential_redemption` chain arm breaks the redeemed token
 * leaf's `(run, round, origin)` seal.
 */
export function shapeSessionLifecycle(
  oracle: SessionLifecycleOracle,
  round: SessionLifecycleRound,
): ShapedSessionLifecycle | SessionLifecycleGap | null {
  const receipts = causalRoleReceipts(round.exchanges, [round.contract], ROLES_OF[oracle])
  if (receipts.kind === 'refused') return causalRoleReceiptGap(receipts)
  const first = receipts.receiptOf
  const arm = (role: string): ProtocolReadArm | null => {
    const ex = first(role)
    return ex ? round.armOf(ex) : null
  }
  const transcript = round.exchanges.map(round.armOf)
  const wrap = (input: ProtocolStateOracleRequest): ProtocolCustodyRequest => ({
    family: 'protocol_state',
    input,
  })
  switch (oracle) {
    case 'forced_session_invalidation': {
      const probe = first('probe')
      const bound = first('victimAliveBefore')
      if (!probe || !bound || FSI_ROLES.some(r => first(r) === undefined)) return null
      const alive = lastAliveReadOf(round.exchanges, bound, probe)
      const second = arm('controlAliveBeforeSecond')
      const input = {
        controlAliveBefore: arm('controlAliveBefore'),
        // Handed over wherever it was recorded: the kernel refuses one out of order or on another session.
        ...(second === null ? {} : { controlAliveBeforeSecond: second }),
        victimAliveBefore: round.armOf(alive),
        probe: arm('probe'),
        victimAfter: arm('victimAfter'),
        controlAfter: arm('controlAfter'),
        actorBaseline: arm('actorBaselineDenied'),
        actorTier: actorTierOf(round.privilegeOf(probe.actorPersona)),
        transcript,
      }
      const cited = ROLES_OF[oracle].map(r => (r === 'victimAliveBefore' ? alive : first(r)))
      const request = wrap({ oracle, input })
      return { request, cited, probe, vulnClass: 'forced_session_invalidation' }
    }
    case 'credential_redemption': {
      // An untagged leak / redemption lineage is wire-derived from the bound own-credential probe (one derivation
      // with Hook 1, `redemptionLineageOf`); any bound lineage role keeps the round's own bindings.
      const ownProbe = first('ownProbe')
      const lineage =
        ownProbe === undefined || REDEMPTION_LINEAGE_ROLES.some(r => first(r) !== undefined)
          ? null
          : redemptionLineageOf(round.exchanges, ownProbe, round.armOf)
      if (lineage?.kind === 'refused') {
        const gap = redemptionLineageGap(lineage)
        return { gap, reasonCode: 'missing_protocol_state_custody', subGap: null }
      }
      const receiptOf = (role: (typeof CR_ROLES)[number]): RecordedRoundExchange | undefined =>
        lineage !== null && isLineageRole(role) ? lineage[role] : first(role)
      const crArm = (role: (typeof CR_ROLES)[number]): ProtocolReadArm | null => {
        const ex = receiptOf(role)
        return ex ? round.armOf(ex) : null
      }
      const chain: RedemptionChainArm[] = []
      for (const role of CR_ROLES) {
        const exchange = receiptOf(role)
        if (exchange === undefined) return null
        chain.push({ role, exchange })
      }
      const receipt = (role: (typeof CR_ROLES)[number]) => chain[CR_ROLES.indexOf(role)]!.exchange
      const leakWrite = receipt('leakWrite')
      const paths = redemptionLeafPathsOf({
        leakWrite,
        redeem: receipt('redeem'),
        probe: round.armOf(receipt('probe')),
        declaredSecretLeafPath: round.pathParam('secretLeafPath'),
        declaredCredentialPath: round.pathParam('credentialPath'),
      })
      if (paths.kind === 'refused') {
        const gap = redemptionPathGap(paths)
        return { gap, reasonCode: 'missing_protocol_state_custody', subGap: null }
      }
      const leaf = sealRedeemedTokenLeafPath(round.custody, leakWrite, chain, paths.secretLeafPath)
      if (leaf.kind === 'unsealed') {
        const gap = unsealedRedemptionGap(leaf)
        return { gap, reasonCode: 'missing_protocol_state_custody', subGap: null }
      }
      const input = {
        secretLeafPath: leaf.redeemedTokenLeafPath,
        credentialPath: paths.credentialPath,
        actorBaselineDenied: crArm('actorBaselineDenied'),
        anonControl: crArm('anonControl'),
        leakWrite: crArm('leakWrite'),
        wrongSecretControl: crArm('wrongSecretControl'),
        redeem: crArm('redeem'),
        probe: crArm('probe'),
        ownRedeem: crArm('ownRedeem'),
        ownProbe: crArm('ownProbe'),
        transcript,
      }
      return {
        request: wrap({ oracle, input }),
        cited: CR_ROLES.map(r => receiptOf(r)),
        probe: receipt('probe'),
        vulnClass: 'auth_bypass',
      }
    }
    default:
      return assertNever(oracle, 'session lifecycle sub-oracle')
  }
}

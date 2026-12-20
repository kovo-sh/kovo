/**
 * `protocol_state` variant `authority_twin_mass_assign` (`layer: verify`): the mass-assignment / prototype-pollution
 * authority twin. The restricted-field premise and the writer's authority are host-verified evidence; an absent /
 * opaque declared writer role is surfaced as `writerRoleGap` (its `elevated` tier is a fail-closed default only).
 */
import { attestHostVerifiedPremise } from '../../../../core/host-verified-premise.ts'
import {
  isScalar,
  readPath,
  type Scalar,
} from '../../../../kernel/oracles/protocol-state-helpers.ts'
import { decodeOp } from '../../../../kernel/oracles/protocol-state-mass-premise.ts'
import type { NonAuthzCustodyRequest } from '../../../inline/non-authz-dispatch.ts'
import { isPlainRecord, requestJsonOf } from '../../prove-csrf-token-carrier.ts'
import { personaInfoOf } from '../../prove-host-core.ts'
import { roundHostOrder } from '../../prove-host-order.ts'
import { resolveBenignReadPath } from '../../prove-mass-assign-read-path.ts'
import { sourceAuthorityTwinPremise } from '../../prove-mass-assign-premise.ts'
import {
  declaredPersonaPrivilege,
  writerAuthorityPrivilege,
} from '../../prove-persona-privilege.ts'
import {
  firstRoleOf,
  NO_CONFIRMED_VETO,
  NO_DIFF_HOOKS,
  paramsOf,
  pathArg,
  protocolArmOf,
  type ProtocolVariant,
  timedArmOf,
} from '../../prove-protocol-state-contracts.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'

/** Sorted-key JSON: equal structures spell equal strings whatever their key order; array order is kept. */
const canonicalJson = (v: unknown): string =>
  JSON.stringify(v, (_key, x: unknown) =>
    isPlainRecord(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x,
  )

/**
 * The value the authority twin compares at `path` of a host-parsed request body, read through the kernel's own
 * own-property grammar (array indices included): a scalar leaf as-is, a non-scalar (array / object / null) as its
 * canonical JSON so distinct structures stay distinct, `undefined` when absent.
 */
export function settledValueAt(json: unknown, path: readonly string[]): Scalar | undefined {
  const r = readPath(json, path)
  if (!r.found) return undefined
  return isScalar(r.value) ? r.value : canonicalJson(r.value)
}

export const variant: ProtocolVariant = {
  shape: (core, state) => {
    const first = firstRoleOf(state, 'authority_twin_mass_assign')
    const timedArm = (ex: RecordedRoundExchange) => timedArmOf(core, state, ex)
    const arm = (ex: RecordedRoundExchange | undefined) => (ex ? timedArm(ex) : null)
    const [before, benign, twinRead, probe, after] = [
      first('beforeRead'),
      first('benignControl'),
      first('twinRead'),
      first('probe'),
      first('afterRead'),
    ]
    const vulnClass =
      paramsOf(state)['vulnClass'] === 'prototype_pollution'
        ? 'prototype_pollution'
        : 'mass_assignment'
    const restrictedWritePath = pathArg(state, 'restrictedWritePath')
    const benignFieldPath = pathArg(state, 'benignFieldPath')
    const benignValue = settledValueAt(benign && requestJsonOf(benign), benignFieldPath)
    const read = resolveBenignReadPath({
      explicit:
        paramsOf(state)['benignReadPath'] === undefined ? null : pathArg(state, 'benignReadPath'),
      benignFieldPath,
      benignValue,
      twinReadback: arm(twinRead),
    })
    if ('gap' in read) {
      const subGap = { gap: 'param_missing', name: 'benignReadPath' } as const
      return { gap: read.gap, reasonCode: 'protocol_state_benign_read_path_unresolved', subGap }
    }
    const writer = probe ? personaInfoOf(core, probe.actorPersona) : null
    const tier = probe && writer?.authenticated ? declaredPersonaPrivilege(writer) : null
    const writerRoleGap =
      tier === 'undeclared' || tier === 'anon'
        ? `writer persona '${probe!.actorPersona}' declares no canonical role (${JSON.stringify(writer!.role)}): ` +
          'declare it or prove with a declared low-privilege persona (role-dependent premise)'
        : undefined
    // Multiplexed transports (GraphQL / JSON-RPC / Server Action / WS) share one path: the premise target also names
    // the probe's decoded operation, through the kernel's own decoder (no second decode grammar).
    const sourced =
      vulnClass === 'mass_assignment' && probe
        ? sourceAuthorityTwinPremise({
            core,
            bindings: state.bindings,
            exchanges: state.exchanges,
            probe,
            fieldPath: restrictedWritePath,
            opId: decodeOp(protocolArmOf(core, state, probe)).opId,
            hostOrder: id => roundHostOrder(state, id),
          })
        : null
    const premise = sourced && sourced.kind !== 'unresolved' ? sourced.premise : null
    const request: NonAuthzCustodyRequest = {
      family: 'protocol_state',
      input: {
        oracle: 'authority_twin_mass_assign',
        input: {
          vulnClass,
          restrictedWritePath,
          restrictedReadPath: pathArg(state, 'restrictedReadPath'),
          attackerValue: settledValueAt(probe && requestJsonOf(probe), restrictedWritePath) ?? '',
          benignFieldPath,
          benignValue: benignValue ?? '',
          benignReadPath: read.path,
          beforeReadback: arm(before),
          benignControlWrite: arm(benign),
          cleanTwinReadback: arm(twinRead),
          probeWrite: arm(probe),
          afterReadback: arm(after),
          transcript: state.exchanges.map(timedArm),
          writerAuthority:
            probe && writer?.authenticated
              ? {
                  hostVerified: attestHostVerifiedPremise('writer_authority'),
                  principalId: probe.actorPersona,
                  privilege: writerAuthorityPrivilege(writer),
                  tenant: writer.tenant,
                }
              : null,
          restrictedFieldPremise: premise,
        },
      },
    }
    const evidence = sourced?.kind === 'resolved' ? sourced.evidence : undefined
    const premiseGap = sourced?.kind === 'unresolved' ? sourced.gap : undefined
    const cited = [evidence, before, benign, twinRead, probe, after]
    const gaps = {
      ...(premiseGap ? { premiseGap } : {}),
      ...(writerRoleGap ? { writerRoleGap } : {}),
    }
    return { request, cited, vulnClass, ...gaps }
  },
  vetoConfirmed: NO_CONFIRMED_VETO,
  diffHooks: NO_DIFF_HOOKS,
}

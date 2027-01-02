/**
 * `protocol_state` variant `authority_twin_mass_assign` (`layer: verify`): the mass-assignment / prototype-pollution
 * authority twin. The restricted-field premise and the writer's authority are host-verified evidence; an absent /
 * opaque declared writer role is surfaced as `writerRoleGap` (its `elevated` tier is a fail-closed default only).
 */
import { attestHostVerifiedPremise } from '../../../../core/host-verified-premise.ts'
import {
  isPrototypeSegment,
  isScalar,
  readPath,
  type Scalar,
} from '../../../../kernel/oracles/protocol-state-helpers.ts'
import type { AuthorityTwinMassAssignInput } from '../../../../kernel/oracles/protocol-state.ts'
import { decodeOp } from '../../../../kernel/oracles/protocol-state-mass-premise.ts'
import { assertNever } from '../../../../../shared/run-status.ts'
import type { ProtocolCustodyRequest } from '../../../inline/non-authz-dispatch.ts'
import { requestBodyViewOf } from '../../prove-csrf-request-view.ts'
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
  paramsOf,
  pathArg,
  protocolArmOf,
  ProtocolParamError,
  type ProtocolVariant,
  type ShapeGap,
  timedArmOf,
} from '../../prove-protocol-state-contracts.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'

type JsonPath = readonly string[]
type AuthorityTwinClass = AuthorityTwinMassAssignInput['vulnClass']

/** The `vulnClass` param as the caller spelled it: a misspelled class is never read as an omitted one. */
type DeclaredClass =
  | { readonly kind: 'undeclared' }
  | { readonly kind: 'declared'; readonly value: AuthorityTwinClass }
  | { readonly kind: 'unknown'; readonly raw: unknown }

function declaredClassOf(raw: unknown): DeclaredClass {
  if (raw === undefined) return { kind: 'undeclared' }
  return raw === 'mass_assignment' || raw === 'prototype_pollution'
    ? { kind: 'declared', value: raw }
    : { kind: 'unknown', raw }
}

/** The declared class; an omitted one follows the write path, by the kernel's own reserved-segment test. */
function twinClassOf(declared: DeclaredClass, restrictedWritePath: JsonPath): AuthorityTwinClass {
  switch (declared.kind) {
    case 'declared':
      return declared.value
    case 'undeclared':
      return restrictedWritePath.some(isPrototypeSegment)
        ? 'prototype_pollution'
        : 'mass_assignment'
    case 'unknown':
      throw new ProtocolParamError(
        { gap: 'param_malformed', name: 'vulnClass' },
        `vulnClass ${JSON.stringify(declared.raw)}: expected mass_assignment or prototype_pollution, ` +
          'or omit it (restrictedWritePath decides)',
      )
    default:
      return assertNever(declared, 'declared authority twin class')
  }
}

/** What a request body holds at one path. The kernel compares scalars only, so only `scalar` carries a value. */
export type SettledLeaf =
  | { readonly kind: 'scalar'; readonly value: Scalar }
  /** An array / object, with the full path of every scalar leaf under it the kernel can read. */
  | { readonly kind: 'composite'; readonly scalarLeafPaths: readonly JsonPath[] }
  /** JSON `null`, or a number outside the finite range: present, but no comparable scalar. */
  | { readonly kind: 'null_value' }
  | { readonly kind: 'absent' }

/** Scalar leaves at or under `at`, bounded by the kernel path grammar's own depth (`readPath` finds nothing deeper). */
function scalarLeafPathsUnder(json: unknown, at: JsonPath): readonly JsonPath[] {
  const { found, value } = readPath(json, at)
  if (!found) return []
  if (isScalar(value)) return [at]
  if (value === null || typeof value !== 'object') return []
  return Object.keys(value).flatMap(k => scalarLeafPathsUnder(json, [...at, k]))
}

/** Reads `path` of a host-parsed request body through the kernel's own-property grammar (array indices included). */
export function settledLeafAt(json: unknown, path: JsonPath): SettledLeaf {
  const { found, value } = readPath(json, path)
  if (!found) return { kind: 'absent' }
  if (isScalar(value)) return { kind: 'scalar', value }
  if (value === null || typeof value !== 'object') return { kind: 'null_value' }
  return { kind: 'composite', scalarLeafPaths: scalarLeafPathsUnder(json, path) }
}

type SettledValue =
  | { readonly kind: 'settled'; readonly value: Scalar }
  | { readonly kind: 'unsettled'; readonly gap: ShapeGap }

/** The scalar `role`'s recorded request carries at `param`'s path, else the param gap naming what is there instead. */
function settledValueOf(
  ex: RecordedRoundExchange,
  role: 'probe' | 'benignControl',
  param: 'restrictedWritePath' | 'benignFieldPath',
  path: JsonPath,
): SettledValue {
  const unsettled = (gap: 'param_missing' | 'param_malformed', why: string): SettledValue => ({
    kind: 'unsettled',
    gap: {
      gap: `${param} ${why}`,
      reasonCode: 'protocol_state_param_malformed',
      subGap: { gap, name: param },
    },
  })
  if (path.length === 0)
    return unsettled('param_missing', `is not set: name the field the ${role} request writes`)
  const at = `${JSON.stringify(path)} of the recorded ${role} request body`
  const reading = requestBodyViewOf(ex)
  switch (reading.kind) {
    case 'empty':
      return unsettled(
        'param_malformed',
        `names nothing at ${at}: the request sent no body, so send the field in a JSON or form body`,
      )
    case 'opaque_binary':
      return unsettled(
        'param_malformed',
        `cannot be read at ${at}: the body is not decodable JSON / form data (a file part or raw bytes make it ` +
          'unreadable), so send the field as { json } or { form }',
      )
    case 'unobserved':
      return unsettled(
        'param_malformed',
        `cannot be read at ${at}: a body was sent, but its content was not recorded, so send the same request with ` +
          'user.fetch and { json } or { form }',
      )
    case 'decoded':
      break
    default:
      return assertNever(reading, 'RequestBodyReading')
  }
  const leaf = settledLeafAt(reading.body.folded, path)
  switch (leaf.kind) {
    case 'scalar':
      return { kind: 'settled', value: leaf.value }
    case 'composite':
      return unsettled(
        'param_malformed',
        `names an array / object at ${at}, and only a scalar leaf is compared: ` +
          (leaf.scalarLeafPaths.length > 0
            ? `use one of ${leaf.scalarLeafPaths.map(p => JSON.stringify(p)).join(', ')}`
            : `it holds no scalar leaf, so write a non-empty value there`),
      )
    case 'null_value':
      return unsettled('param_malformed', `names no scalar at ${at}: write a non-null scalar there`)
    case 'absent':
      return unsettled('param_malformed', `names nothing at ${at}: the body has no such field`)
    default:
      return assertNever(leaf, 'settled request leaf')
  }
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
    const restrictedWritePath = pathArg(state, 'restrictedWritePath')
    const benignFieldPath = pathArg(state, 'benignFieldPath')
    const vulnClass = twinClassOf(
      declaredClassOf(paramsOf(state)['vulnClass']),
      restrictedWritePath,
    )
    // No recorded write, no value to read: the settlement names the missing arm.
    if (!probe || !benign) return null
    const attacker = settledValueOf(probe, 'probe', 'restrictedWritePath', restrictedWritePath)
    if (attacker.kind === 'unsettled') return attacker.gap
    const control = settledValueOf(benign, 'benignControl', 'benignFieldPath', benignFieldPath)
    if (control.kind === 'unsettled') return control.gap
    const benignValue = control.value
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
    const writer = personaInfoOf(core, probe.actorPersona)
    const tier = writer.authenticated ? declaredPersonaPrivilege(writer) : null
    const writerRoleGap =
      tier === 'undeclared' || tier === 'anon'
        ? `writer persona '${probe.actorPersona}' declares no canonical role (${JSON.stringify(writer.role)}): ` +
          'declare it or prove with a declared low-privilege persona (role-dependent premise)'
        : undefined
    // Multiplexed transports (GraphQL / JSON-RPC / Server Action / WS) share one path: the premise target also names
    // the probe's decoded operation, through the kernel's own decoder (no second decode grammar).
    const sourced =
      vulnClass === 'mass_assignment'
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
    const request: ProtocolCustodyRequest = {
      family: 'protocol_state',
      input: {
        oracle: 'authority_twin_mass_assign',
        input: {
          vulnClass,
          restrictedWritePath,
          restrictedReadPath: pathArg(state, 'restrictedReadPath'),
          attackerValue: attacker.value,
          benignFieldPath,
          benignValue,
          benignReadPath: read.path,
          beforeReadback: arm(before),
          benignControlWrite: arm(benign),
          cleanTwinReadback: arm(twinRead),
          probeWrite: arm(probe),
          afterReadback: arm(after),
          transcript: state.exchanges.map(timedArm),
          writerAuthority: writer.authenticated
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
    const premiseGap = sourced?.kind === 'unresolved' ? sourced : undefined
    const cited = [evidence, before, benign, twinRead, probe, after]
    const gaps = {
      ...(premiseGap ? { premiseGap } : {}),
      ...(writerRoleGap ? { writerRoleGap } : {}),
    }
    return { request, cited, probe, vulnClass, ...gaps }
  },
  vetoConfirmed: NO_CONFIRMED_VETO,
}

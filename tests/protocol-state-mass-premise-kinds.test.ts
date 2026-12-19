/**
 * `authority_twin_mass_assign` restricted-field premise kinds (defensive QA confirmation kernel, <5s, $0).
 *
 * Only four host-attested kinds prove a field is RESTRICTED: `schema_read_only`, `whitebox_server_managed`,
 * `cross_tenant_reference`, `whitebox_declared_restriction`. A standalone `capability_unlock` bracket (PIM / JIT
 * self-activation: one credential, one operation, forbidden-then-accepted) proves a capability grant, not a field
 * restriction, and fails closed as a missing premise; the dead `privileged_sibling_writer` kind is gone.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateAuthorityTwinMassAssign,
  evaluateProtocolStateOracle,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const CORPUS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), 'parity/corpus')
const JIT_CASE = 'r305-c59-mass-premise-standalone-unlock-jit-fp'
const MISSING = 'authority_twin_mass_assign_restricted_premise_missing'

interface Pin {
  id: string
  side: 'fp' | 'tp'
  expectedRejectedBy?: string
  input: AuthorityTwinMassAssignInput
}
const pinsOf = (caseId: string): Pin[] =>
  (JSON.parse(readFileSync(join(CORPUS_DIR, `${caseId}.json`), 'utf8')) as { r305Pins: Pin[] })
    .r305Pins
const pin = (caseId: string, pinId: string): AuthorityTwinMassAssignInput =>
  structuredClone(pinsOf(caseId).find(p => p.id === pinId)!.input)
const withPremise = (input: AuthorityTwinMassAssignInput, patch: Record<string, unknown>) =>
  ({
    ...input,
    restrictedFieldPremise: { ...input.restrictedFieldPremise, ...patch },
  }) as AuthorityTwinMassAssignInput

/** One confirming clean twin per sufficient restriction kind (shared with the r3-05 premise corpus). */
const KIND_TWINS = [
  [
    'schema_read_only',
    'r3-05-mass-assign-elevated-editable-boolean-fp',
    'elevated-editable-boolean-clean-twin',
  ],
  [
    'whitebox_server_managed',
    'r3-05-mass-assign-lowpriv-editable-enum-fp',
    'lowpriv-editable-enum-clean-twin',
  ],
  [
    'cross_tenant_reference',
    'r3-05-mass-assign-opus-foreign-ref-coercion-fp',
    'foreign-ref-clean-twin',
  ],
  [
    'whitebox_declared_restriction',
    'r3-05-mass-assign-elevated-role-dependent-fp',
    'elevated-role-dependent-clean-twin',
  ],
] as const

describe('mass-assign premise kinds (@kernel)', () => {
  it('standalone unlock corpus pins: unlock-only chains reject, the declared-restriction twin confirms', () => {
    const pins = pinsOf(JIT_CASE)
    assert.ok(pins.some(p => p.side === 'fp') && pins.some(p => p.side === 'tp'))
    for (const p of pins) {
      const v = evaluateProtocolStateOracle(p as never)
      if (p.side === 'tp') {
        assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        assert.equal(v.evidence.premiseKind, 'whitebox_declared_restriction')
      } else {
        assert.equal(p.input.restrictedFieldPremise!.kind, 'capability_unlock', p.id)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      }
    }
  })

  it('each sufficient restriction kind confirms only when host-verified', () => {
    for (const [kind, caseId, pinId] of KIND_TWINS) {
      const twin = pin(caseId, pinId)
      assert.equal(twin.restrictedFieldPremise!.kind, kind)
      const ok = evaluateAuthorityTwinMassAssign(twin)
      assert.equal(ok.confirmed, true, `${kind}: ${ok.rejectedBy} ${ok.reason}`)
      assert.equal(ok.evidence.premiseKind, kind)
      for (const hostVerified of [false, 'true', 1, undefined]) {
        const v = evaluateAuthorityTwinMassAssign(withPremise(twin, { hostVerified }))
        assert.equal(v.rejectedBy, MISSING, `${kind} hostVerified=${String(hostVerified)}`)
      }
    }
  })

  it('an unlock bracket never substitutes for (or upgrades) a restriction premise', () => {
    const unlock = pin(JIT_CASE, 'standalone-unlock-jit-activation-fp')
    const { deniedBefore, grantedAfter } = unlock.restrictedFieldPremise as unknown as Record<
      string,
      unknown
    >
    for (const [kind, caseId, pinId] of KIND_TWINS) {
      const v = evaluateAuthorityTwinMassAssign(
        withPremise(pin(caseId, pinId), { kind: 'capability_unlock', deniedBefore, grantedAfter }),
      )
      assert.equal(v.rejectedBy, MISSING, kind)
    }
    // A role-dependent declared restriction still needs a low-privilege writer; an unlock bracket does not help.
    const elevated = pin(
      'r3-05-mass-assign-elevated-role-dependent-fp',
      'elevated-role-dependent-fp',
    )
    const withBracket = withPremise(elevated, { deniedBefore, grantedAfter })
    assert.equal(
      evaluateAuthorityTwinMassAssign(withBracket).rejectedBy,
      'authority_twin_mass_assign_elevated_writer_role_dependent_premise',
    )
  })

  it('the retired privileged_sibling_writer kind fails closed as a missing premise', () => {
    const twin = pin(JIT_CASE, 'declared-restriction-clean-twin')
    const v = evaluateAuthorityTwinMassAssign(
      withPremise(twin, {
        kind: 'privileged_sibling_writer',
        rolePremise: {
          hostVerified: hostVerifiedPremiseForTest(),
          kind: 'role_defining_mutation',
          changedField: 'role',
        },
      }),
    )
    assert.equal(v.rejectedBy, MISSING)
  })
})

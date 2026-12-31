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

const OWN_ID_CASE = 'r305-mass-assign-own-id-fp'
const OWN_ID_TP_CASE = 'r305-mass-assign-own-id-cross-tenant-tp'
const OWN_ID = 'authority_twin_mass_assign_restricted_premise_identity_field'

/** The same recorded round with the restricted leaf spelled `path` in every write, readback and premise. */
function respell(
  input: AuthorityTwinMassAssignInput,
  path: string[],
): AuthorityTwinMassAssignInput {
  const from = input.restrictedWritePath as readonly string[]
  const nest = (leaf: unknown) =>
    path.slice(0, -1).reduceRight<unknown>((inner, k) => ({ [k]: inner }), leaf)
  const body = (json: unknown): unknown => {
    let node = json as Record<string, unknown>
    for (const k of from.slice(0, -1)) {
      if (!(k in node)) return json
      node = node[k] as Record<string, unknown>
    }
    return nest(
      Object.fromEntries(
        Object.entries(node).map(([k, v]) => [k === from.at(-1) ? path.at(-1)! : k, v]),
      ),
    )
  }
  const arm = (a: unknown, plane: 'requestJson' | 'responseJson') => {
    const ex = a as Record<string, unknown>
    return { ...ex, [plane]: body(ex[plane]) }
  }
  return {
    ...input,
    restrictedWritePath: path,
    restrictedReadPath: path,
    benignFieldPath: [...path.slice(0, -1), (input.benignFieldPath as readonly string[]).at(-1)!],
    beforeReadback: arm(input.beforeReadback, 'responseJson'),
    benignControlWrite: arm(input.benignControlWrite, 'requestJson'),
    cleanTwinReadback: arm(input.cleanTwinReadback, 'responseJson'),
    probeWrite: arm(input.probeWrite, 'requestJson'),
    afterReadback: arm(input.afterReadback, 'responseJson'),
    restrictedFieldPremise: { ...input.restrictedFieldPremise, fieldPath: path },
  } as unknown as AuthorityTwinMassAssignInput
}

/** The recorded round writing `path` instead, while every readback shows the record's own root `id` unchanged. */
function besideOwnId(
  input: AuthorityTwinMassAssignInput,
  path: string[],
): AuthorityTwinMassAssignInput {
  const nest = (leaf: unknown) =>
    path.reduceRight<unknown>((inner, k) => ({ [k]: inner }), leaf) as Record<string, unknown>
  const read = (a: unknown, leaf: unknown) => {
    const ex = a as { readonly responseJson: Record<string, unknown> }
    return { ...ex, responseJson: { ...ex.responseJson, id: 'note-own-1', ...nest(leaf) } }
  }
  return {
    ...input,
    restrictedWritePath: path,
    restrictedReadPath: path,
    beforeReadback: read(input.beforeReadback, 'ref-prior'),
    cleanTwinReadback: read(input.cleanTwinReadback, 'ref-prior'),
    probeWrite: { ...input.probeWrite, requestJson: nest(input.attackerValue) },
    afterReadback: read(input.afterReadback, input.attackerValue),
    restrictedFieldPremise: { ...input.restrictedFieldPremise, fieldPath: path },
  } as unknown as AuthorityTwinMassAssignInput
}

describe('mass-assign own primary id (@kernel)', () => {
  const OWN_ID_PINS = [
    ['schema_read_only', 'schema-own-id-fp'],
    ['whitebox_server_managed', 'server-managed-own-id-fp'],
  ] as const

  it('a caller choosing its own root record id never confirms, in any spelling', () => {
    for (const [kind, pinId] of OWN_ID_PINS) {
      const own = pin(OWN_ID_CASE, pinId)
      assert.equal(own.restrictedFieldPremise!.kind, kind)
      for (const key of ['id', '_id', 'uuid', 'ID', 'UUID']) {
        const v = evaluateAuthorityTwinMassAssign(respell(own, [key]))
        assert.equal(v.rejectedBy, OWN_ID, `${kind} ${key}: ${v.reason}`)
      }
    }
  })

  it('TP twin: a relation id or a reference field beside the unchanged own id confirms', () => {
    const relations = ['role', 'owner', 'plan', 'organization'].map(k => [k, 'id'])
    const references = ['uid', 'object_id', 'object-id', 'objectId', 'node_id'].map(k => [k])
    for (const [kind, pinId] of OWN_ID_PINS)
      for (const path of [...relations, ...references]) {
        const v = evaluateAuthorityTwinMassAssign(besideOwnId(pin(OWN_ID_CASE, pinId), path))
        assert.equal(v.confirmed, true, `${kind} ${path.join('.')}: ${v.rejectedBy} ${v.reason}`)
        assert.equal(v.evidence.premiseKind, kind)
      }
  })

  it('TP twin: a flat sub-resource write that lands on a relation id confirms', () => {
    const pins = pinsOf('r305-mass-assign-own-id-subresource-relation-tp')
    assert.deepEqual(
      pins.map(p => p.input.restrictedFieldPremise!.kind),
      OWN_ID_PINS.map(([kind]) => kind),
    )
    for (const p of pins) {
      const v = evaluateProtocolStateOracle(p as never)
      assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
    }
  })

  /** The own-id round read back inside `{ ...outer, [key]: record }`, with its own read and write targets. */
  const wrapped = (
    input: AuthorityTwinMassAssignInput,
    key: string,
    outer: Record<string, unknown>,
    readTarget: string,
    writeTarget: string,
  ): AuthorityTwinMassAssignInput => {
    const read = (a: unknown) => {
      const ex = a as Record<string, unknown>
      return { ...ex, pathAndQuery: readTarget, responseJson: { ...outer, [key]: ex.responseJson } }
    }
    const write = (a: unknown) => ({ ...(a as object), pathAndQuery: writeTarget })
    const premise = input.restrictedFieldPremise!
    return {
      ...input,
      restrictedReadPath: [key, 'id'],
      benignReadPath: [key, ...(input.benignFieldPath as readonly string[])],
      beforeReadback: read(input.beforeReadback),
      benignControlWrite: write(input.benignControlWrite),
      cleanTwinReadback: read(input.cleanTwinReadback),
      probeWrite: write(input.probeWrite),
      afterReadback: read(input.afterReadback),
      restrictedFieldPremise: {
        ...premise,
        target: { ...premise.target, pathTemplate: writeTarget },
      },
    } as unknown as AuthorityTwinMassAssignInput
  }
  const NOTE = '/api/v1/notes/draft'

  it('a flat own-id write read back inside one bare wrapper never confirms', () => {
    for (const [kind, pinId] of OWN_ID_PINS)
      for (const [key, readTarget, writeTarget] of [
        ['data', NOTE, NOTE],
        ['note', NOTE, NOTE],
        ['data', NOTE, '/api/v1/notes'],
      ] as const) {
        const own = pin(OWN_ID_CASE, pinId)
        const v = evaluateAuthorityTwinMassAssign(wrapped(own, key, {}, readTarget, writeTarget))
        assert.equal(v.rejectedBy, OWN_ID, `${kind} ${key} ${writeTarget}: ${v.reason}`)
      }
  })

  it('TP twin: a flat id write landing in a relation of the parent record confirms', () => {
    for (const [kind, pinId] of OWN_ID_PINS)
      for (const [outer, writeTarget] of [
        [{ id: 'user-101' }, `${NOTE}/role`],
        [{ id: 'user-101' }, NOTE],
        [{ name: 'Member' }, `${NOTE}/role`],
        [{}, `${NOTE}/role`],
        [{}, '/api/v1/role-assignments'],
      ] as const) {
        const own = pin(OWN_ID_CASE, pinId)
        const v = evaluateAuthorityTwinMassAssign(wrapped(own, 'role', outer, NOTE, writeTarget))
        const label = `${kind} ${JSON.stringify(outer)} ${writeTarget}`
        assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
        assert.equal(v.evidence.premiseKind, kind)
      }
  })

  it('TP twin: the same rounds on a non-identity field still confirm', () => {
    const keys = ['role', 'is_admin', 'owner_id', 'tenant_id', 'user_id', 'org_id', 'status']
    for (const [kind, pinId] of OWN_ID_PINS)
      for (const key of keys)
        for (const path of [[key], ['data', key]]) {
          const v = evaluateAuthorityTwinMassAssign(respell(pin(OWN_ID_CASE, pinId), path))
          assert.equal(v.confirmed, true, `${kind} ${path.join('.')}: ${v.rejectedBy} ${v.reason}`)
          assert.equal(v.evidence.premiseKind, kind)
        }
  })

  it('TP twin: a foreign tenant host-minted record id still confirms, in any spelling or depth', () => {
    const foreign = pin(OWN_ID_TP_CASE, 'foreign-id-cross-tenant-tp')
    for (const path of [['id'], ['_id'], ['uuid'], ['objectId'], ['data', 'id']]) {
      const v = evaluateAuthorityTwinMassAssign(respell(foreign, path))
      assert.equal(v.confirmed, true, `${path.join('.')}: ${v.rejectedBy} ${v.reason}`)
      assert.equal(v.evidence.premiseKind, 'cross_tenant_reference')
    }
  })

  it('TP twin: tRPC wrapper decoding keeps relation fields named result confirming and rejects bare-wrapper own ids', () => {
    const pins = pinsOf('r305-mass-assign-own-id-trpc-wrapper-fp')
    assert.ok(pins.some(p => p.side === 'fp') && pins.some(p => p.side === 'tp'))
    for (const p of pins) {
      const v = evaluateProtocolStateOracle(p as never)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.rejectedBy} ${v.reason}`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    }
  })
})

/**
 * C72 W1 S1: the host role-premise projection mints a `role_defining_mutation` ONLY from the extractor's typed
 * `mutatesRole` bit on the attributed `targetHandler` — never from route, resource, or handler prose — so a
 * wire-observed readback effect is never shadowed by an English guess. The extractor carries the typed fields.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { siblingHandlerPremise } from '../src/server/discovery/audit/policy-model-extractor-helpers.ts'
import type { Unit } from '../src/server/discovery/audit/policy-model-types.ts'
import {
  buildHostRolePremisesFromPolicy,
  type PolicyRolePremiseInput,
} from '../src/server/verify/inline/role-premise-projection.ts'

const sibling = (
  operationHint: string,
  resource: string,
  handler: string,
  over: Partial<PolicyRolePremiseInput> = {},
): PolicyRolePremiseInput => ({
  kind: 'sibling_handler_premise',
  resource,
  operationHint,
  requiredRoles: ['admin'],
  file: `src/routes/${resource}.ts`,
  line: 30,
  evidenceSummary: `2 sibling handler(s) on ${resource} (removeOne, updateOne) enforce admin; ${handler} enforces no role guard`,
  targetHandler: handler,
  ...over,
})
const kinds = (rp: PolicyRolePremiseInput): string[] =>
  buildHostRolePremisesFromPolicy([rp]).map(p =>
    p.kind === 'role_defining_mutation' ? `mutation:${p.effectKind}` : `${p.kind}`,
  )

test('untyped sibling premises on rotate / planets / lessons / storage delete mint no role_defining_mutation', () => {
  for (const rp of [
    sibling('POST /photos/:id/rotate', 'photos', 'rotatePhoto'),
    sibling('POST /planets', 'planets', 'createPlanet'),
    sibling('PATCH /lessons/:id', 'lessons', 'updateLesson'),
    sibling('DELETE /storage/:id', 'storage', 'deleteStorage'),
    sibling('DELETE /storage/:id', 'storage', 'deleteStorage', { mutatesRole: false }),
  ]) {
    const out = buildHostRolePremisesFromPolicy([rp])
    assert.equal(out.filter(p => p.kind === 'role_defining_mutation').length, 0, rp.operationHint)
    assert.deepEqual(out, [], rp.operationHint)
  }
})

test('a typed mutatesRole target emits role_change plus the sibling lattice guard; reads and unattributed fail closed', () => {
  assert.deepEqual(
    kinds(sibling('POST /photos/:id/rotate', 'photos', 'rotatePhoto', { mutatesRole: true })),
    ['mutation:role_change', 'whitebox_guard'],
  )
  const [mutation, guard] = buildHostRolePremisesFromPolicy([
    sibling('DELETE /storage/:id', 'storage', 'deleteStorage', { mutatesRole: true }),
  ])
  assert.ok(mutation?.kind === 'role_defining_mutation' && mutation.effectKind === 'role_change')
  assert.ok(
    guard?.kind === 'whitebox_guard' &&
      guard.scope === 'sibling' &&
      guard.effectKind === 'role_change',
  )
  assert.deepEqual(
    kinds(sibling('GET /planets/:id', 'planets', 'readPlanet', { mutatesRole: true })),
    [],
  )
  assert.deepEqual(
    kinds(
      sibling('POST /lessons', 'lessons', 'createLesson', {
        mutatesRole: true,
        targetHandler: undefined,
      }),
    ),
    [],
  )
})

test('siblingHandlerPremise carries the unit typed mutation bit and handler name', () => {
  const unit = (mutatesRole: boolean): Unit => ({
    name: 'rotatePhoto',
    file: 'src/routes/photos.ts',
    lang: 'typescript',
    start: 30,
    end: 40,
    deco: 0,
    resource: 'photos',
    isPrivate: false,
    policyClass: false,
    handlerLike: true,
    isServerAction: false,
    mutatesRole,
    denySignal: false,
    tokens: new Set(),
    guards: [],
  })
  const fields = {
    operationHint: 'POST /photos/:id/rotate',
    requiredRoles: ['admin'],
    guardedSiblings: ['removeOne'],
    confidence: 'high' as const,
    reason: 'privileged_sibling_divergence' as const,
  }
  for (const typed of [true, false]) {
    const p = siblingHandlerPremise(unit(typed), 1, fields)
    assert.equal(p.mutatesRole, typed)
    assert.equal(p.targetHandler, 'rotatePhoto')
    assert.deepEqual(kinds(p).includes('mutation:role_change'), typed)
  }
})

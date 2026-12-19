/**
 * Boolean role-flag premises come from the flag identifier resolving to ONE role token (`isAdmin`, `is_staff`); compound
 * flags whose role meaning would need an English connective reading (`isAdminOrUp`, `isModeratorOrAbove`) resolve no role
 * here (R2: no natural-language wordlists over identifier names). Their semantics are read structurally from the accessor
 * body instead (`cam-guard-getters.ts`), never guessed from the name.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'

const controllerFor = (flags: readonly (readonly [string, string])[]): string => {
  const routes = flags.map(([path], i) => `router.post('${path}', handler${i})`).join('\n')
  const handlers = flags
    .map(
      ([, read], i) => `export async function handler${i}(req, res) {
  if (!${read}) return res.sendStatus(403)
  return res.json(await store.update(req.body))
}`,
    )
    .join('\n')
  return `import { Router } from 'express'\nconst router = Router()\n${routes}\n${handlers}\n`
}
const modelOf = (text: string): PolicyModel =>
  extractPolicyModel({
    index: {
      files: [{ rel: 'server/controllers/settings.ts', ext: '.ts', text }],
      truncated: false,
      bytesRead: 0,
    },
    env: {},
  })
const premisesFor = (m: PolicyModel, hint: string) =>
  m.rolePremises.filter(p => p.operationHint === hint)

test('single-token boolean role flags still emit their role as a whitebox_guard_premise', () => {
  const cases = [
    ['/server/scan', 'req.user.isAdmin', ['admin']],
    ['/audit/export', 'req.user.is_staff', ['staff']],
  ] as const
  const m = modelOf(controllerFor(cases.map(([path, read]) => [path, read])))
  for (const [path, read, roles] of cases) {
    const ps = premisesFor(m, `POST ${path}`)
    assert.equal(ps.length, 1, read)
    assert.equal(ps[0]!.kind, 'whitebox_guard_premise', read)
    assert.deepEqual(ps[0]!.requiredRoles, roles, read)
  }
})

test('compound flags never become role premises via an English connective reading of the name (R2)', () => {
  const reads = [
    'req.user.isAdminOrUp',
    'req.user.isModeratorOrAbove',
    'req.user.isAdminOrHigher',
    'req.user.isManagerAtLeast',
    'req.user.is_staff_or_above',
    'req.user.isOwnerOrAdmin',
    'req.user.isAdminNote',
    'req.user.isOrgAdminOrUp',
  ]
  const m = modelOf(controllerFor(reads.map((read, i) => [`/neg/${i}`, read])))
  reads.forEach((read, i) => assert.deepEqual(premisesFor(m, `POST /neg/${i}`), [], read))
  assert.deepEqual(m.rolePremises, [])
})

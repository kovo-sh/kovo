/**
 * Grant-derived composite verify options never promote an owner / admin persona to attacker, whatever tenant other
 * grant personas declare: every typed or untyped elevated persona stays a forbidden shortcut (fail closed).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/replay/composite-grant-helpers.ts'

type Persona = {
  roleLabel?: string
  privilege?: string
  tenantRef?: string
  loginConfig?: { email: string }
}
const optionsOf = (entries: Record<string, Persona>) =>
  buildCompositeVerifyOptionsFromGrant({
    personas: new Map(
      Object.entries(entries).map(([handle, p], i) => [handle, { id: `p${i}`, handle, ...p }]),
    ) as never,
  })
const FOREIGN: Persona = { roleLabel: 'member', privilege: 'member', tenantRef: 'globex' }

describe('owners stay forbidden shortcuts beside a foreign-tenant persona', () => {
  const owners: Record<string, Persona> = {
    'typed owner': { roleLabel: 'owner', privilege: 'owner', tenantRef: 'acme' },
    'typed admin': { roleLabel: 'admin', privilege: 'admin', tenantRef: 'acme' },
    'untyped owner label': { roleLabel: 'owner' },
    'tenant-scoped owner label': { roleLabel: 'owner (acme)' },
  }
  for (const [name, owner] of Object.entries(owners))
    test(name, () => {
      const opts = optionsOf({ actor: owner, foreign: FOREIGN })
      assert.deepEqual(opts?.attackerPersonas, ['foreign'])
      assert.deepEqual(opts?.forbiddenShortcutPersonas, ['actor'])
    })

  test('an owner whose account also declares the foreign tenant is never an attacker', () => {
    const opts = optionsOf({
      owner: { ...owners['typed owner'], loginConfig: { email: 'o@acme.test' } },
      owner__globex: { ...FOREIGN, loginConfig: { email: 'o@acme.test' } },
      foreign: FOREIGN,
    })
    assert.equal(opts?.attackerPersonas?.includes('owner'), false)
    assert.equal(opts?.forbiddenShortcutPersonas?.includes('owner'), true)
  })
})

import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { resolveHostRole } from '../src/server/verify/inline/persona-role-order.ts'

const persona = (over: Partial<ResolvedPersona>): ResolvedPersona => ({
  id: 'p1',
  handle: 'p1',
  roleLabel: '',
  originAllowlist: [],
  authKind: 'bearer',
  headerName: null,
  secret: 's',
  canaryMarkers: [],
  ...over,
})

test('host role comes from the typed privilege or role-label membership, never from handle spelling', () => {
  assert.deepEqual(resolveHostRole(persona({ handle: 'x', privilege: 'owner' })), {
    role: 'owner',
    roleRank: 4,
  })
  assert.deepEqual(resolveHostRole(persona({ handle: 'x', roleLabel: 'admin@acme' })), {
    role: 'admin',
    roleRank: 3,
  })
  assert.deepEqual(resolveHostRole(persona({ handle: 'admin_acme' })), { role: null, roleRank: -1 })
})

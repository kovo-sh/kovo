/** The persona sign-in surface is vault-attested: only a login-recipe persona carries one (hermetic, `$0`). */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { personaSignInSurfaceOf } from '../src/server/engine/coding-swarm/host-signin-seed-read.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'

const ORIGIN = 'https://app-a.example.test'
const base = {
  headerName: null,
  roleLabel: 'member',
  originAllowlist: [ORIGIN],
  secret: 'not-a-real-secret',
  canaryMarkers: [],
}
const LOGIN: ResolvedPersona = {
  ...base,
  ...{ id: 'principal_a', handle: 'principal_a', tenantRef: 'tenant-a', authKind: 'login' },
  loginConfig: { loginUrl: `${ORIGIN}/login`, email: 'a@example.test' } as never,
}
const HEADER: ResolvedPersona = {
  ...base,
  ...{ id: 'principal_b', handle: 'principal_b', tenantRef: 'tenant-b', authKind: 'header' },
  headerName: 'x-api-key',
}

test('only a login-recipe persona is `vault_login`; the runtime summary carries it', () => {
  assert.deepEqual(personaSignInSurfaceOf(LOGIN), { kind: 'vault_login' })
  assert.deepEqual(personaSignInSurfaceOf(HEADER), { kind: 'none' })
  assert.deepEqual(personaSignInSurfaceOf(undefined), { kind: 'none' })
  const seam = createTestExecutionSeam({
    storage: realRunStore(after).store,
    swarmRuntime: {
      persistSwarmLead: () => {}, // no durable run board in this harness
      personas: new Map([LOGIN, HEADER].map(p => [p.id, p])),
    },
    principals: [],
  })
  const byId = new Map(resolvePersonas(seam).summaries.map(p => [p.id, p.signIn]))
  assert.deepEqual(byId.get('principal_a'), { kind: 'vault_login' })
  assert.equal(byId.get('principal_b'), undefined)
})

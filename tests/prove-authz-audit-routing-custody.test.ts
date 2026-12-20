/**
 * Rung-1 (<1s, $0) pin for the C59 4-lens seam audit routing: a `--prove` alias that IS a declared mode of its route
 * (`self_role_grant`, `resource_scoped_rbac`) resolves to that mode's contract, never the route's `defaultMode`
 * (`bfla`); an explicit `mode` still wins.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: 'org-a', role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'alice', tenant: 'org-a', role: 'member', authenticated: true, routingHeaders: {} },
]

/** A dry-run host: preflight + registry contract only; the transport is never reached. */
function dryRunHost() {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'c59-audit-routing',
    targetOrigin: 'http://127.0.0.1:9',
    send: async () => {
      throw new Error('dry run never sends')
    },
    personas: attestedPersonas(PERSONAS),
  })
}

async function requiredRolesOf(oracle: string, mode?: string): Promise<readonly string[]> {
  const out = await dryRunHost().runProofScript(
    { oracle, script: '', ...(mode ? { mode } : {}) },
    { dryRun: true },
  )
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'dry_run_ready', out.hint ?? '')
  // The dry run lists the resolved mode contract verbatim: `mode <m> (<dialect>): roles [a, b] host [...]; ...`.
  const line = (out.hint ?? '').split('\n').find(l => l.startsWith('mode '))
  const roles = line?.match(/: roles \[([^\]]*)\]/)?.[1]
  return roles ? roles.split(', ') : []
}

describe('C59 alias mode routing (never overridden by the route defaultMode)', () => {
  test('self_role_grant resolves its own contract, not bfla', async () => {
    const roles = await requiredRolesOf('self_role_grant')
    for (const r of ['superiorControl', 'deniedBefore', 'twinProbe', 'twinGrantedAfter'])
      assert.ok(roles.includes(r), `${r} in ${roles.join(',')}`)
    assert.ok(!roles.includes('privilegedControl'), roles.join(','))
  })

  test('resource_scoped_rbac resolves its own contract (beforeRead / afterRead required)', async () => {
    const roles = await requiredRolesOf('resource_scoped_rbac')
    for (const r of ['privilegedControl', 'beforeRead', 'probe', 'afterRead'])
      assert.ok(roles.includes(r), `${r} in ${roles.join(',')}`)
    assert.notDeepEqual(roles, await requiredRolesOf('intra_tenant_rbac'))
  })

  test('a non-mode alias keeps the route default; an explicit mode still wins', async () => {
    assert.deepEqual(await requiredRolesOf('role_escalation'), await requiredRolesOf('bfla'))
    const explicit = await requiredRolesOf('self_role_grant', 'bfla')
    assert.deepEqual(explicit, await requiredRolesOf('intra_tenant_rbac'))
  })
})

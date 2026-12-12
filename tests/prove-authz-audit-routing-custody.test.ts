/**
 * Rung-1 (<1s, $0) pins for the C59 4-lens seam audit routing + coaching blockers:
 *   - a `--prove` alias that IS a declared mode of its route (`self_role_grant`, `resource_scoped_rbac`) resolves to that
 *     mode's contract, never the route's `defaultMode` (`bfla`); an explicit `mode` still wins;
 *   - every C59 slot reject code coaches a concrete step (never `retry_unchanged`), and a known non-RBAC settlement keeps
 *     its own coaching for a code another kernel shares.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: 'org-a', role: 'admin', authenticated: true },
  { id: 'alice', tenant: 'org-a', role: 'member', authenticated: true },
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
  return out.expectedRoles?.required ?? []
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

const C59_SLOT_CODES = [
  'superior_control_unbound',
  'priv_control_unbound',
  'alive_before_unbound',
  'alive_after_unbound',
  'member_alive_unbound',
  'self_identity_unanchored',
  'readback_unbound',
  'readback_not_self_record',
  'anon_gate_unbound',
  'anon_denial_unbound',
  'origin_not_quiesced',
] as const

describe('C59 slot reject coaching (never retry_unchanged)', () => {
  for (const code of C59_SLOT_CODES)
    test(`${code} names a concrete step`, () => {
      for (const settlement of [undefined, 'intra_tenant_rbac'] as const) {
        const next = proveNextMoveOf({
          reasonCode: code,
          fix: [],
          visibility: null,
          probe: { status: 200 },
          ...(settlement ? { settlement } : {}),
        })
        assert.equal(next.category, 'evidence_gap', next.line)
        assert.ok(next.line.startsWith(`evidence_gap: ${code}: `), next.line)
        assert.match(next.line, /then re-run|pivot/)
        assert.doesNotMatch(next.line, /re-run the same script unchanged/)
      }
    })

  test('a denied probe still pivots: the target enforces the operation', () => {
    const next = proveNextMoveOf({
      reasonCode: 'priv_control_unbound',
      fix: [],
      visibility: null,
      probe: { status: 403 },
    })
    assert.equal(next.category, 'target_enforced_pivot')
  })

  test('a known non-RBAC settlement keeps its own coaching for a shared code', () => {
    const next = proveNextMoveOf({
      reasonCode: 'readback_unbound',
      fix: [],
      visibility: null,
      probe: { status: 200 },
      settlement: 'tenancy',
    })
    assert.doesNotMatch(next.line, /self_role_grant|resource_scoped_rbac/)
  })
})

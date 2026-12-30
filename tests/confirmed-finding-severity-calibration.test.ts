/**
 * Cross-tenant severity calibration (Rung-1, hermetic, <2s, zero internal mocks): a host-sealed cross-tenant kernel
 * confirmation (route persona premise `cross_tenant` + fact-log probe / owner tenants that differ) persists the owning
 * tenant (`principal_b`) as `resourceTenant` and scores `PR` against that tenant (`low_privilege`: the attacker's
 * `owner` role in its OWN tenant never lowers the score), `S:C`, and the owning tenant's records as sensitive -> High.
 * Same-tenant non-sensitive reads, ambiguous tenancy, and worker-asserted tenants never inflate. The end-to-end cases
 * persist through the real `bindHostReceiptPersistence` -> real `createFindingSink` -> real sqlite `Store`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { RoleName } from '../src/server/oracle-invariants.ts'
import { Store } from '../src/server/store.ts'
import {
  confirmedCvssOf,
  kernelCustodyReceiptRow,
  kernelCustodyTenancyOf,
  type KernelCustodyActor,
  type KernelCustodyTenancy,
} from '../src/server/verify/confirmed-finding-copy.ts'
import { settledQuestionOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:9'

describe('kernelCustodyTenancyOf (host facts only, fail closed)', () => {
  const facts = (probeTenant: string | null, citedTenants: (string | null)[]) => ({
    pairing: 'cross_tenant' as const,
    authzRoute: true,
    actor: { kind: 'attested', privilege: 'member' } as const,
    method: 'GET',
    probeTenant,
    citedTenants,
    servedTenants: citedTenants,
  })

  it('a cross-tenant route with one foreign cited tenant names the owning tenant', () => {
    assert.deepEqual(kernelCustodyTenancyOf(facts('tenant-a', ['tenant-b', 'tenant-a', null])), {
      kind: 'cross_tenant',
      ownerTenant: 'tenant-b',
    })
  })

  it('same tenant, no probe tenant, several foreign tenants, or a non-cross-tenant route never cross', () => {
    for (const tenancy of [
      kernelCustodyTenancyOf(facts('tenant-a', ['tenant-a', null])),
      kernelCustodyTenancyOf(facts(null, ['tenant-a', 'tenant-b'])),
      kernelCustodyTenancyOf(facts('tenant-a', ['tenant-b', 'tenant-c'])),
      kernelCustodyTenancyOf({ ...facts('tenant-a', ['tenant-b']), pairing: 'same_tenant' }),
      kernelCustodyTenancyOf({ ...facts('tenant-a', ['tenant-b']), pairing: null }),
    ]) {
      assert.deepEqual(tenancy, { kind: 'not_crossed' })
    }
  })
})

describe('kernel custody receipt -> CVSS', () => {
  const cvssOf = (
    tenancy: KernelCustodyTenancy,
    method: 'GET' | 'PUT',
    actor: KernelCustodyActor = { kind: 'attested', privilege: 'owner' },
  ) => {
    const receipt = kernelCustodyReceiptRow({
      vulnClass: 'bola',
      target: { origin: ORIGIN, method, pathAndQuery: '/api/docs/7' },
      exchangeIds: ['ex_probe'],
      oobEventIds: [],
      actor,
      tenancy,
      confirmed: true,
      rule: 'coding_prove:cross_tenant_read',
      reason: 'kernel_confirmed',
      observed: 'kernel_confirmed',
    })
    return {
      receipt,
      cvss: confirmedCvssOf({ kind: 'single_hop', vulnClass: 'bola', receipt, hostCustody: true }),
    }
  }

  it('host-sealed cross-tenant IDOR read / write scores PR against the owning tenant -> High', () => {
    for (const method of ['GET', 'PUT'] as const) {
      const { receipt, cvss } = cvssOf({ kind: 'cross_tenant', ownerTenant: 'tenant-b' }, method)
      assert.equal(receipt.receipt.resourceTenant, 'tenant-b')
      assert.equal(
        receipt.receipt.actorTier,
        'low_privilege',
        'own-tenant owner role is irrelevant',
      )
      assert.equal(receipt.receipt.requiredRole, undefined)
      assert.ok(cvss)
      assert.equal(cvss.components.PR, 'L')
      assert.equal(cvss.components.S, 'C')
      assert.ok(
        cvss.severity === 'high' || cvss.severity === 'critical',
        `${method} ${cvss.vector}`,
      )
      assert.equal(cvss.score, 7.7, method)
    }
  })

  it('same-tenant non-sensitive reads never inflate (S:U, C:L)', () => {
    const viewer = cvssOf({ kind: 'not_crossed' }, 'GET', { kind: 'attested', privilege: 'viewer' })
    assert.equal(viewer.receipt.receipt.resourceTenant, undefined)
    assert.equal(viewer.cvss?.vector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N')
    assert.equal(viewer.cvss?.severity, 'medium')
    const owner = cvssOf({ kind: 'not_crossed' }, 'GET')
    assert.equal(owner.receipt.receipt.requiredRole, 'owner')
    assert.equal(owner.cvss?.components.PR, 'H')
    assert.equal(owner.cvss?.components.S, 'U')
    assert.equal(owner.cvss?.components.C, 'L')
  })

  it('a worker-asserted or unconfirmed tenant never raises scope or data class', () => {
    const receipt = {
      receipt: { resourceTenant: 'tenant-b', actorTier: 'low_privilege' as const },
      verification: { confirmed: true, vulnClass: 'bola' },
    }
    const worker = confirmedCvssOf({
      kind: 'single_hop',
      vulnClass: 'bola',
      receipt,
      hostCustody: false,
    })
    assert.equal(worker?.vector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N')
    const unconfirmed = confirmedCvssOf({
      kind: 'single_hop',
      vulnClass: 'bola',
      receipt: { ...receipt, verification: { confirmed: false, vulnClass: 'bola' } },
      hostCustody: true,
    })
    assert.equal(unconfirmed?.components.S, 'U')
    assert.equal(unconfirmed?.components.C, 'L')
  })
})

interface Persona {
  readonly actor: string
  readonly tenant: string
  readonly privilege: RoleName
}

/** Fact log of an owner plant, the attacker's probe, and the owner's re-read (host-bound personas and tenants). */
function tenancyLog(attacker: Persona, owner: Persona): HostFactLog {
  const log = new HostFactLog({ runId: 'run-severity' })
  for (const [exchangeId, who, method] of [
    ['ex_plant', owner, 'POST'],
    ['ex_probe', attacker, 'GET'],
    ['ex_reread', owner, 'GET'],
  ] as const) {
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method,
      pathAndQuery: method === 'POST' ? '/api/docs' : '/api/docs/7',
      status: 200,
      timestampMs: 1_700_000_000_000,
      actor: who.actor,
      actorPrivilege: who.privilege,
      actorTenant: who.tenant,
    })
  }
  return log
}

async function persistTenancy(
  t: TestContext,
  attacker: Persona,
  owner: Persona,
  route: { readonly oracle: string; readonly vulnClass: string } = {
    oracle: 'cross_tenant_read',
    vulnClass: 'bola',
  },
) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-severity-calibration-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'tenancy', 'test')
  const recorded = createRecordingFindingSink({ storage, run, assignment })
  const persist = bindHostReceiptPersistence({
    sink: recorded.sink,
    factLog: tenancyLog(attacker, owner),
    secrets: [],
  })
  const ref = persist({
    ...route,
    confirmed: true,
    reasonCode: 'kernel_confirmed',
    exchangeIds: ['ex_plant', 'ex_probe', 'ex_reread'],
    oobEventIds: [],
    target: { kind: 'probe_exchange', exchangeId: 'ex_probe' },
    settlement: 'two_round',
  })
  assert.ok(ref, 'the kernel-confirmed receipt persists')
  const finding = storage.queryFindings(run.id, { id: ref.findingId, limit: 1 })[0]
  assert.ok(finding)
  return { ref, finding, outcome: recorded.outcomes[0]! }
}

describe('seam host receipt -> real FindingSink -> sqlite finding row', () => {
  it('host-sealed cross-tenant IDOR by an own-tenant owner persists principal_b tenancy and High', async t => {
    const { ref, finding, outcome } = await persistTenancy(
      t,
      { actor: 'alice', tenant: 'tenant-a', privilege: 'owner' },
      { actor: 'bob', tenant: 'tenant-b', privilege: 'owner' },
    )
    assert.equal(outcome.receipt.receipt.resourceTenant, 'tenant-b')
    assert.equal(outcome.receipt.receipt.actorTier, 'low_privilege')
    assert.equal(finding.severity, 'high')
    assert.equal(finding.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N')
    assert.deepEqual('calibration' in ref && ref.calibration, {
      severity: 'high',
      cvssScore: 7.7,
      primitive: 'bola',
    })
  })

  it('an outsider download of an export, on a route one persona may call, keeps its cross-tenant receipt and review scope', async t => {
    const oracle = 'exported_artifact_download'
    const { outcome } = await persistTenancy(
      t,
      { actor: 'alice', tenant: 'tenant-a', privilege: 'member' },
      { actor: 'bob', tenant: 'tenant-b', privilege: 'owner' },
      { oracle, vulnClass: 'auth_bypass' },
    )
    assert.equal(outcome.receipt.receipt.resourceTenant, 'tenant-b')
    assert.equal(outcome.receipt.receipt.actorTier, 'low_privilege')
    assert.deepEqual(settledQuestionOf(oracle), { kind: 'access_control', actor: 'cross_tenant' })
  })

  it('same-tenant twin (non-sensitive read) persists no tenant crossing and stays Medium', async t => {
    const { finding, outcome } = await persistTenancy(
      t,
      { actor: 'alice', tenant: 'tenant-a', privilege: 'viewer' },
      { actor: 'bob', tenant: 'tenant-a', privilege: 'owner' },
    )
    assert.equal(outcome.receipt.receipt.resourceTenant, undefined)
    assert.equal(outcome.receipt.receipt.requiredRole, 'viewer')
    assert.equal(finding.severity, 'medium')
    assert.equal(finding.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N')
  })
})

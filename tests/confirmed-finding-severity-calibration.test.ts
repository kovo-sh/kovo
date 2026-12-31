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
import {
  deriveTier2VerifiedCvss31,
  deriveVerifiedCvss31,
  type Tier2CvssFacts,
} from '../src/server/verify/cvss-v31.ts'
import { tier2CvssOf } from '../src/server/verify/tier2-cvss-facts.ts'
import type { LiveEffectWitness } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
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

describe('Tier 2 Live Verified row -> CVSS (advisory)', () => {
  const FACTS: Tier2CvssFacts = {
    vulnClass: 'bola',
    method: 'GET',
    actorTier: 'low_privilege',
    crossTenant: false,
    effectDataClass: 'unattested',
  }
  const vectorOf = (over: Partial<Tier2CvssFacts>) =>
    deriveTier2VerifiedCvss31({ ...FACTS, ...over })?.vector.replace('CVSS:3.1/AV:N/AC:L/', '')

  it('is the one calibrator, and every unattested axis takes its lower arm', () => {
    const { effectDataClass, ...grade } = deriveTier2VerifiedCvss31(FACTS)!
    assert.equal(effectDataClass, 'metadata')
    const metadata = { ...FACTS, actorTier: 'low_privilege', effectDataClass: 'metadata' } as const
    assert.deepEqual(grade, deriveVerifiedCvss31(metadata))
    assert.deepEqual([grade.score, grade.severity], [4.3, 'medium'])
    assert.equal(vectorOf({ actorTier: 'unattested' }), vectorOf({}))
    // A class name that says "secret" is no attested data class.
    const secret = { vulnClass: 'secret_disclosure' }
    assert.match(vectorOf(secret)!, /C:L/)
    assert.match(vectorOf({ ...secret, effectDataClass: 'sensitive' })!, /C:H/)
    assert.equal(vectorOf({ vulnClass: 'a_name_no_registry_knows' }), undefined)
  })

  it('method, actor tier and tenancy each move only their own metric', () => {
    assert.equal(vectorOf({}), 'PR:L/UI:N/S:U/C:L/I:N/A:N')
    assert.equal(vectorOf({ method: 'PUT' }), 'PR:L/UI:N/S:U/C:N/I:L/A:N')
    assert.equal(vectorOf({ actorTier: 'high_privilege' }), 'PR:H/UI:N/S:U/C:L/I:N/A:N')
    assert.equal(vectorOf({ crossTenant: true }), 'PR:L/UI:N/S:C/C:L/I:N/A:N')
    // The role a prober holds in its own tenant is none in the owner's.
    const admin = { actorTier: 'high_privilege', crossTenant: true } as const
    assert.equal(vectorOf(admin), vectorOf({ crossTenant: true }))
    // Nobody signed in, or nobody known, crossed no tenant.
    for (const actorTier of ['unauthenticated', 'unattested'] as const)
      assert.match(vectorOf({ actorTier, crossTenant: true })!, /S:U/)
  })

  const SECRET = 'kovo_canary_0123456789abcdef'
  const fact = (id: string, seq: number, over: Partial<KisFact>): KisFact => ({
    ...{ exchangeId: id, seq, sentOrder: seq * 2, doneOrder: seq * 2 + 1, origin: ORIGIN },
    ...{ method: 'GET', path: '/api/docs/7', query: {}, requestHeaders: {}, status: 200 },
    ...{ actorPersona: 'ann', actorTenant: 'tenant-a', actorRole: 'member' },
    ...over,
  })
  const doc = (title: string) => {
    const responseJson = { id: 'doc-7', title, note: SECRET }
    return { responseJson, responseBody: JSON.stringify(responseJson) }
  }
  const BEN = { actorPersona: 'ben', actorTenant: 'tenant-b' }
  const attempt = (
    facts: readonly KisFact[],
    ownerTenant: string,
    claims: object = {},
  ): KernelInputSnapshotV1 =>
    ({
      ...{ schemaVersion: 1, oracle: 'cross_tenant_read', opId: null, outcome: 'rejected' },
      facts,
      personas: [
        { handle: 'ann', tenantRef: 'tenant-a', role: 'member' },
        { handle: 'ben', tenantRef: ownerTenant, role: 'member' },
      ],
      canaries: [
        {
          ...{ value: SECRET, purpose: 'victim_secret', ownerPersona: 'ben', ownerTenant },
          ...{ mintedInExchangeId: null, mintedSeq: null },
        },
      ],
      claims: { probe: 'probe', anonControls: [], controls: [], transcript: null, ...claims },
    }) as unknown as KernelInputSnapshotV1
  const DISCLOSED: LiveEffectWitness = {
    kind: 'disclosure',
    probeExchangeId: 'probe',
    bearing: { kind: 'principal', mint: 'counterparty' },
    carrier: { kind: 'decoded_leaves', leafCount: 3 },
  }
  const gradeOf = (
    snapshot: KernelInputSnapshotV1 | null,
    over: { effect?: LiveEffectWitness; method?: string; vulnClass?: string } = {},
  ) =>
    tier2CvssOf({
      ...{ vulnClass: 'tenancy_canary', method: 'GET', effect: DISCLOSED, snapshot },
      effectDataClass: 'metadata',
      ...over,
    })!.components

  it('a served mint of another tenant crosses; a peer, a parent tenant, an echo and a lost capsule do not', () => {
    const served = fact('probe', 1, doc('Plan'))
    assert.partialDeepStrictEqual(gradeOf(attempt([served], 'tenant-b')), {
      ...{ PR: 'L', S: 'C', C: 'L', I: 'N' },
    })
    const parent = { tenantHierarchy: [['tenant-b', ['tenant-a']]] }
    for (const [name, snapshot] of [
      ['peer', attempt([served], 'tenant-a')],
      ['parent', attempt([served], 'tenant-b', parent)],
      ['echo', attempt([{ ...served, query: { q: SECRET } }], 'tenant-b')],
      ['no mint', attempt([fact('probe', 1, { responseJson: { id: 1 } })], 'tenant-b')],
      ['lost', null],
    ] as const)
      assert.partialDeepStrictEqual(gradeOf(snapshot), { PR: 'L', S: 'U', C: 'L' }, name)
  })

  it('a write crosses only where the changed state held the other tenant mint before it', () => {
    const effect: LiveEffectWitness = {
      ...{ kind: 'state_delta', probeExchangeId: 'probe', plane: 'http_readback' },
      changed: ['title'],
    }
    const round = (ownerTenant: string, sent: string) =>
      attempt(
        [
          fact('before', 1, { ...BEN, actorTenant: ownerTenant, ...doc('Plan') }),
          fact('probe', 2, { method: 'PUT', requestBody: { title: sent } }),
          fact('after', 3, { ...BEN, actorTenant: ownerTenant, ...doc('Changed by ann') }),
        ],
        ownerTenant,
      )
    const write = { effect, method: 'PUT' }
    assert.partialDeepStrictEqual(gradeOf(round('tenant-b', 'Changed by ann'), write), {
      ...{ S: 'C', C: 'N', I: 'L' },
    })
    assert.equal(gradeOf(round('tenant-a', 'Changed by ann'), write).S, 'U')
    assert.equal(gradeOf(round('tenant-b', 'something else'), write).S, 'U', 'not this write')
  })

  it('PR:N needs the anonymity the broker attested; an admin scores PR:H; a disclosure is a read', () => {
    const anonymous = {
      ...{ actorPersona: null, actorTenant: null, actorRole: null, isAnonymous: true },
      ...doc('Plan'),
    }
    const armIdentity = {
      ...{ kind: 'attested', principal: { kind: 'anonymous' }, atoms: [], negotiation: [] },
      domain: 'a'.repeat(64),
    } as unknown as NonNullable<KisFact['armIdentity']>
    const asked = { vulnClass: 'info_disclosure' }
    const by = (over: Partial<KisFact>) =>
      gradeOf(attempt([fact('probe', 1, { ...doc('Plan'), ...over })], 'tenant-a'), asked).PR
    assert.equal(by({ ...anonymous, armIdentity }), 'N')
    assert.equal(by(anonymous), 'L')
    assert.equal(by({ actorRole: 'admin' }), 'H')
    const search = { method: 'POST', vulnClass: 'bfla' }
    const answered = attempt([fact('probe', 1, { method: 'POST', ...doc('Plan') })], 'tenant-a')
    assert.partialDeepStrictEqual(gradeOf(answered, search), { C: 'L', I: 'N' })
  })
})

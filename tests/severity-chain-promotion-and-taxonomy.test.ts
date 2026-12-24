/**
 * Severity calibration seams (Rung-1, hermetic, <2s, zero internal mocks): the floor's single-hop `kernel.prove`
 * cross-tenant confirmation names its host-armed decisive probe, so its fact-log tenant seals the crossing (`S:C`,
 * High) instead of the last cited exchange; a chain-promotion merge of two confirmed findings keeps the higher
 * severity whole; an anonymous read of a private owner object scores `PR:N` / `C:H` while same-tenant non-sensitive
 * reads stay Medium; and the SSO / credentialed-CORS classes resolve to registered taxonomy + CVSS profiles. Real
 * kernel, real `HostFactLog`, real `bindHostReceiptPersistence` -> real `FindingSink` -> real sqlite `Store`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

import type { Finding } from '../src/domain.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import { resolveFindingChainPromotion } from '../src/server/core/dedup/finding-chain-promotion.ts'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
  type HostConfirmedProofReceipt,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { Store } from '../src/server/store.ts'
import { personaPrivilegeLookup } from '../src/server/verify/coding-prove/prove-persona-privilege.ts'
import { settleSingleHopProve } from '../src/server/verify/coding-prove/prove-single-hop.ts'
import { confirmedCvssOf } from '../src/server/verify/confirmed-finding-copy.ts'
import { deriveVerifiedCvss31 } from '../src/server/verify/cvss-v31.ts'
import { attributionFromTaxonomy, lookupVulnTaxonomy } from '../src/vuln-taxonomy.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4100'

/** Broker-signed wire provenance of a request that transmitted no credential at all. */
const CREDENTIAL_FREE_WIRE: WireCredentialProvenance = {
  authenticated: false,
  source: 'none',
  sources: [],
  personaHandle: null,
  session: null,
  headerNames: [],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}

async function persistThrough(
  t: TestContext,
  factLog: HostFactLog,
  receipt: HostConfirmedProofReceipt,
) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-severity-chain-taxonomy-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'tenancy', 'test')
  const recorded = createRecordingFindingSink({ storage, run, assignment })
  const ref = bindHostReceiptPersistence({ sink: recorded.sink, factLog, secrets: [] })(receipt)
  assert.ok(ref, 'the kernel-confirmed receipt persists')
  const finding = storage.queryFindings(run.id, { id: ref.findingId, limit: 1 })[0]
  assert.ok(finding)
  return { finding, outcome: recorded.outcomes[0]! }
}

describe('floor single-hop cross-tenant read: the host-armed probe seals probeTenant', () => {
  const victimRecord = JSON.stringify({
    id: 'inv_b_3Hw8Kp',
    type: 'invoices',
    attributes: {
      tenant_id: 'tenant-b',
      owner: 'principal_b',
      title: 'retainer kovo-seed-b-7Hq2Zr9WmX4p',
    },
  })
  const path = '/api/invoices/inv_b_3Hw8Kp'
  const floorLog = (): HostFactLog => {
    const log = new HostFactLog({ runId: 'run-floor' })
    const rows = [
      ['own_b', 'principal_b', 'tenant-b', 200, victimRecord],
      ['cross_a', 'principal_a', 'tenant-a', 200, victimRecord],
      ['anon', 'anonymous', null, 401, '{"error":"unauthorized"}'],
    ] as const
    rows.forEach(([exchangeId, actor, tenant, status, body], i) =>
      log.recordExchange({
        seq: i + 1,
        exchangeId,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: path,
        status,
        actor,
        ...(tenant ? { actorTenant: tenant, actorRole: 'member' as const } : {}),
        rawResponseBody: body,
        responseHeaders: { 'content-type': 'application/json' },
        timestampMs: 1000 + i,
      }),
    )
    return log
  }

  it('persists principal_b as resourceTenant and scores S:C High (never the last cited anonymous 401)', async t => {
    const factLog = floorLog()
    const settled = settleSingleHopProve(
      {
        runId: 'run-floor',
        origin: ORIGIN,
        factLog,
        kernel: createKernel(),
        personaPrivilegeOf: personaPrivilegeLookup([
          { id: 'principal_a', role: 'member', authenticated: true },
          { id: 'principal_b', role: 'member', authenticated: true },
        ]),
        isRecorded: id => factLog.getExchange(id) != null,
      },
      {
        oracle: 'bola',
        hypothesis: 'persona differential',
        evidenceRefs: ['own_b', 'cross_a', 'anon'],
      },
    )
    assert.equal(settled.kind, 'confirmed')
    assert.ok(settled.kind === 'confirmed')
    assert.equal(settled.probeExchangeId, 'cross_a')
    const target = hostReceiptTargetOf(null, settled.probeExchangeId)
    assert.deepEqual(target, { kind: 'probe_exchange', exchangeId: 'cross_a' })
    const { finding, outcome } = await persistThrough(t, factLog, {
      oracle: settled.result.oracle,
      vulnClass: settled.vulnClass,
      confirmed: true,
      reasonCode: settled.result.reasonCode,
      exchangeIds: settled.exchangeIds,
      oobEventIds: [],
      target,
      settlement: 'single_hop',
    })
    assert.equal(outcome.receipt.receipt.resourceTenant, 'tenant-b')
    assert.equal(outcome.receipt.receipt.actorTier, 'low_privilege')
    assert.equal(finding.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N')
    assert.equal(finding.severity, 'high')
  })
})

describe('chain-promotion merge of two confirmed findings keeps the higher severity', () => {
  const chain = (id: string, severity: Finding['severity'], paths: readonly string[]): Finding =>
    ({
      id,
      origin: ORIGIN,
      title: `chain ${id}`,
      status: 'confirmed',
      severity,
      reason: 'reason',
      remediation: 'remediation',
      evidenceIds: [`ev-${id}`],
      scopeRevision: 1,
      findingKind: 'multi_step_chain',
      evidence: {
        compositeReceipt: {
          chainId: `c-${id}`,
          hops: paths.map((p, i) => ({
            hopId: `h${i}`,
            target: { method: 'POST', pathAndQuery: p },
          })),
        },
      },
    }) as Finding
  const richMedium = chain('rich', 'medium', [
    '/api/carts',
    '/api/checkout',
    '/api/payments',
    '/api/refunds',
  ])
  const leanHigh = chain('lean', 'high', ['/api/profile', '/api/avatars'])

  it('a higher-severity incoming revision wins even when it is not the richer composite', () => {
    const promotion = resolveFindingChainPromotion(richMedium, leanHigh)
    assert.equal(promotion.basis, 'composite_richness')
    assert.equal(promotion.kind, 'revised')
    assert.equal(promotion.snapshot.severity, 'high')
    assert.ok(
      promotion.snapshot.evidenceRefs.includes('ev-rich'),
      'the corroborating loser keeps its refs',
    )
  })

  it('a lower-severity incoming revision never replaces the existing higher severity, however rich', () => {
    const promotion = resolveFindingChainPromotion(leanHigh, richMedium)
    assert.equal(promotion.kind, 'unchanged')
    assert.equal(promotion.snapshot.severity, 'high')
  })

  it('an equal-severity tie still falls to the strictly richer incoming composite', () => {
    const leanMedium = { ...leanHigh, severity: 'medium' } as Finding
    assert.equal(resolveFindingChainPromotion(leanMedium, richMedium).kind, 'revised')
    assert.equal(resolveFindingChainPromotion(richMedium, leanMedium).kind, 'unchanged')
  })
})

describe('anonymous private-owner read calibrates confidentiality (no same-tenant inflation)', () => {
  /** Owner plant + the owner's re-read, a refused other-tenant control, and the decisive anonymous probe read. */
  const anonReadLog = (probeStatus = 200): HostFactLog => {
    const log = new HostFactLog({ runId: 'run-anon' })
    log.recordExchange({
      exchangeId: 'ex_plant',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/docs',
      status: 201,
      timestampMs: 1_700_000_000_000,
      actor: 'bob',
      actorPrivilege: 'owner',
      actorTenant: 'tenant-b',
    })
    log.recordExchange({
      exchangeId: 'ex_denied',
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/docs/7',
      status: 403,
      timestampMs: 1_700_000_000_001,
      actor: 'alice',
      actorPrivilege: 'member',
      actorTenant: 'tenant-a',
    })
    log.recordExchange({
      exchangeId: 'ex_probe',
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/docs/7',
      status: probeStatus,
      timestampMs: 1_700_000_000_002,
      wireCredentialProvenance: CREDENTIAL_FREE_WIRE,
      // The broker records the request header plane; an unrecorded plane never proves credential-free.
      requestHeaders: {},
    })
    return log
  }
  const receipt = (exchangeIds: readonly string[]): HostConfirmedProofReceipt => ({
    oracle: 'missing_authentication',
    vulnClass: 'missing_authentication',
    confirmed: true,
    reasonCode: 'kernel_confirmed',
    exchangeIds,
    oobEventIds: [],
    target: { kind: 'probe_exchange', exchangeId: 'ex_probe' },
    settlement: 'two_round',
  })

  it('anonymous read of the owner object: PR:N, S:U, C:H -> High, owner tenant persisted', async t => {
    const { finding, outcome } = await persistThrough(
      t,
      anonReadLog(),
      receipt(['ex_plant', 'ex_denied', 'ex_probe']),
    )
    assert.equal(outcome.receipt.receipt.actorTier, 'unauthenticated')
    assert.equal(outcome.receipt.receipt.resourceTenant, 'tenant-b')
    assert.equal(finding.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N')
    assert.equal(finding.severity, 'high')
  })

  it('an anonymous read citing no owner-served exchange stays PR:N C:L (never inflated)', async t => {
    const { finding, outcome } = await persistThrough(
      t,
      anonReadLog(),
      receipt(['ex_denied', 'ex_probe']),
    )
    assert.equal(outcome.receipt.receipt.resourceTenant, undefined)
    assert.equal(finding.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N')
    assert.equal(finding.severity, 'medium')
  })

  it('same-tenant non-sensitive and worker-asserted reads never inflate', () => {
    const sameTenant = confirmedCvssOf({
      kind: 'single_hop',
      vulnClass: 'bola',
      receipt: {
        receipt: { actorTier: 'low_privilege', requiredRole: 'viewer' },
        verification: { confirmed: true, vulnClass: 'bola' },
      },
      hostCustody: true,
    })
    assert.equal(sameTenant?.vector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N')
    const workerAsserted = confirmedCvssOf({
      kind: 'single_hop',
      vulnClass: 'missing_authentication',
      receipt: {
        receipt: { actorTier: 'unauthenticated', resourceTenant: 'tenant-b' },
        verification: { confirmed: true, vulnClass: 'missing_authentication' },
      },
      hostCustody: false,
    })
    // missing_authentication never requires a privilege (PR:N); a worker-asserted owner never raises C.
    assert.equal(workerAsserted?.vector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N')
  })
})

describe('SSO / credentialed-CORS classes resolve to registered taxonomy + CVSS (no fallback)', () => {
  const cases = [
    [
      'sso_credential_leak',
      'CWE-522',
      'auth-identity',
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N',
      'high',
    ],
    [
      'sso_login_csrf',
      'CWE-352',
      'cors-client-side',
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N',
      'medium',
    ],
    [
      'cors_credentialed_read',
      'CWE-942',
      'cors-client-side',
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N',
      'medium',
    ],
  ] as const
  for (const [vulnClass, cwe, owasp, vector, severity] of cases) {
    it(`${vulnClass} -> ${cwe} / ${vector}`, () => {
      assert.equal(lookupVulnTaxonomy(vulnClass)?.id, vulnClass)
      const attribution = attributionFromTaxonomy(vulnClass)
      assert.equal(attribution.unclassified, false)
      assert.equal(attribution.cwe, cwe)
      assert.equal(attribution.category, owasp)
      const method = vulnClass === 'sso_login_csrf' ? 'POST' : 'GET'
      const cvss = deriveVerifiedCvss31({
        vulnClass,
        method,
        actorTier: 'low_privilege',
        crossTenant: false,
      })
      assert.ok(cvss, `${vulnClass} has a calibrated CVSS profile`)
      assert.equal(cvss.vector, vector)
      assert.equal(cvss.severity, severity)
    })
  }
})

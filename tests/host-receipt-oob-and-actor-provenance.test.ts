/**
 * Host-receipt OOB + actor provenance contract (Rung-1, hermetic, <5s): a kernel-confirmed `HostConfirmedProofReceipt`
 * projects onto `KernelCustodyReceiptInput` / the persisted receipt row WITHOUT erasing its kernel-cited OOB event ids
 * or the host-resolved actor of the decisive probe. An authenticated OOB confirmation therefore persists non-empty
 * `oobEventIds` plus `requiredRole`, and its CVSS is `PR:L` (never the anonymous `PR:N` 8.6); the anonymous twin (the
 * broker-signed wire provenance proves zero credential) persists `actorTier: 'unauthenticated'` and stays `PR:N`; a
 * probe with no wire attestation is `unattested` and fails closed to `PR:L`; an OOB id absent from the run fact log
 * fails closed. The 2-round seam threads round receipts' OOB ids.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  bindHostReceiptPersistence,
  type HostConfirmedProofReceipt,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { confirmedCvssOf } from '../src/server/verify/confirmed-finding-copy.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'

const ORIGIN = 'http://127.0.0.1:1'
const OOB_ID = 'oob:tok-1:1700000000500'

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

type ActorFixture = 'authenticated' | 'anonymous' | 'unattested' | 'cookie_without_actor'

function oobLog(actor: ActorFixture): HostFactLog {
  const log = new HostFactLog({ runId: 'run-1' })
  for (const [exchangeId, pathAndQuery] of [
    ['r1-probe', '/fetch?url=canary-1'],
    ['r2-probe', '/fetch?url=canary-2'],
  ] as const) {
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery,
      status: 200,
      timestampMs: 1_700_000_000_000,
      ...(actor === 'authenticated' ? { actor: 'alice', actorPrivilege: 'member' as const } : {}),
      ...(actor === 'anonymous' ? { wireCredentialProvenance: CREDENTIAL_FREE_WIRE } : {}),
      ...(actor === 'cookie_without_actor'
        ? { wireCredentialProvenance: CREDENTIAL_FREE_WIRE, requestHeaders: { Cookie: 'sid=1' } }
        : {}),
    })
  }
  log.recordOobEvent({
    id: OOB_ID,
    token: 'tok-1',
    targetOrigin: ORIGIN,
    delivered: true,
    stage: 'immediate',
    receivedAtMs: 1_700_000_000_500,
  })
  return log
}

function sinkOf(confirms: ConfirmedOutcome[]): FindingSink {
  return {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
}

const receipt = (
  overrides: Partial<HostConfirmedProofReceipt> = {},
): HostConfirmedProofReceipt => ({
  oracle: 'oob_custody',
  vulnClass: 'ssrf',
  confirmed: true,
  reasonCode: 'kernel_confirmed',
  exchangeIds: ['r1-probe', 'r2-probe'],
  oobEventIds: [OOB_ID],
  target: { kind: 'probe_exchange', exchangeId: 'r2-probe' },
  settlement: 'two_round',
  ...overrides,
})

function persistedCvss(c: ConfirmedOutcome) {
  return confirmedCvssOf({
    kind: 'single_hop',
    vulnClass: c.vulnClass,
    receipt: c.receipt,
    hostCustody: true,
  })
}

describe('host receipt -> kernel custody receipt keeps OOB + actor provenance', () => {
  it('authenticated OOB confirmation: finding copy and receipt agree on oobEventIds, actor and PR:L', () => {
    const confirms: ConfirmedOutcome[] = []
    const persist = bindHostReceiptPersistence({
      sink: sinkOf(confirms),
      factLog: oobLog('authenticated'),
      secrets: [],
    })
    assert.deepEqual(persist(receipt()), {
      findingId: 'finding-1',
      created: true,
      calibration: { severity: 'high', cvssScore: 7.7, primitive: 'ssrf' },
    })
    const c = confirms[0]!
    assert.equal(c.kind, 'kernel')
    assert.deepEqual(c.receipt.receipt.oobEventIds, [OOB_ID])
    assert.equal(c.receipt.receipt.requiredRole, 'member', 'host-resolved actor privilege')
    assert.equal(c.receipt.receipt.actorTier, 'low_privilege')
    assert.deepEqual((c.artifact.payload as { oobEventIds: unknown }).oobEventIds, [OOB_ID])
    const cvss = persistedCvss(c)
    assert.ok(cvss, 'ssrf has a calibrated profile')
    assert.match(cvss.vector, /\/PR:L\//)
    assert.doesNotMatch(cvss.vector, /\/PR:N\//)
    assert.notEqual(cvss.score, 8.6)
    assert.equal(c.finding.severity, cvss.severity, 'stored finding band == sink-calibrated band')
    assert.ok(typeof c.replaySpec !== 'function', 'kernel custody hands a built replay spec')
    assert.equal(c.replaySpec.severity, cvss.severity)
  })

  it('host-attested anonymous twin: credential-free wire persists actorTier unauthenticated and PR:N', () => {
    const confirms: ConfirmedOutcome[] = []
    const persist = bindHostReceiptPersistence({
      sink: sinkOf(confirms),
      factLog: oobLog('anonymous'),
      secrets: [],
    })
    assert.ok(persist(receipt()))
    const c = confirms[0]!
    assert.deepEqual(c.receipt.receipt.oobEventIds, [OOB_ID])
    assert.equal(c.receipt.receipt.requiredRole, undefined)
    assert.equal(c.receipt.receipt.actorTier, 'unauthenticated')
    const cvss = persistedCvss(c)!
    assert.match(cvss.vector, /\/PR:N\//)
    assert.equal(cvss.score, 8.6)
  })

  it('unattested twins: no wire attestation, or a credential header, is ambiguity, never anonymity (PR:L)', () => {
    for (const actor of ['unattested', 'cookie_without_actor'] as const) {
      const confirms: ConfirmedOutcome[] = []
      const persist = bindHostReceiptPersistence({
        sink: sinkOf(confirms),
        factLog: oobLog(actor),
        secrets: [],
      })
      assert.ok(persist(receipt()))
      const c = confirms[0]!
      assert.equal(c.receipt.receipt.requiredRole, undefined)
      assert.equal(c.receipt.receipt.actorTier, 'unattested', actor)
      assert.match(persistedCvss(c)!.vector, /\/PR:L\//)
      assert.equal(c.finding.severity, persistedCvss(c)!.severity)
    }
  })

  it('an OOB event id absent from the run fact log fails closed (null, 0 rows)', () => {
    const confirms: ConfirmedOutcome[] = []
    const persist = bindHostReceiptPersistence({
      sink: sinkOf(confirms),
      factLog: oobLog('authenticated'),
      secrets: [],
    })
    assert.equal(persist(receipt({ oobEventIds: [OOB_ID, 'oob:forged:1'] })), null)
    assert.equal(confirms.length, 0)
  })
})

function stubHost(t: TestContext, outcome: ProofScriptOutcome): void {
  t.mock.method(
    CodingProveHost.prototype,
    'runProofScriptDecisive',
    async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
      outcome,
      probeExchangeId: 'r2-probe',
    }),
  )
}

describe('2-round seam threads the round receipts OOB ids into the persisted receipt', () => {
  it('kernel-cited round oobEventIds + probe actor reach the FindingSink verbatim', async t => {
    const factLog = oobLog('authenticated')
    const confirms: ConfirmedOutcome[] = []
    stubHost(t, {
      confirmed: true,
      oracle: 'oob_custody',
      round: 2,
      reasonCode: 'kernel_confirmed',
      receipt: {
        round1: { vulnClass: 'ssrf', exchangeIds: ['r1-probe'], oobEventIds: [OOB_ID] },
        round2: { vulnClass: 'ssrf', exchangeIds: ['r2-probe'], oobEventIds: [OOB_ID] },
      },
    })
    const kernel = createSeamKernelPort(
      {
        runId: 'run-1',
        seam: {
          browser: null,
          v9CrossOriginRead: null,
          v9CrossSiteOrigin: null,
          v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
          v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
          v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
          v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
          v9AdjudicatorTransportOf: () => () =>
            Promise.reject(new Error('fixture: no adjudicator egress')),
          storage: { event: () => {}, run: id => ({ id, approvedPersonaIds: [] }) },
          swarmRuntime: {
            persistSwarmLead: () => {},
            factLog,
            persistProveArtifact: () => {},
            persistHostConfirmedReceipt: bindHostReceiptPersistence({
              sink: sinkOf(confirms),
              factLog,
              secrets: [],
            }),
          },
        },
        bump: () => {},
      },
      async () => {
        throw new Error('Unexpected network request')
      },
      [ORIGIN],
      [],
    )
    const out = await kernel.runProofScript({
      oracle: 'oob_custody',
      script: "await kovo.prove('oob_custody')",
    })
    assert.equal(out.confirmed, true)
    assert.equal(confirms.length, 1)
    const row = confirms[0]!.receipt.receipt
    assert.deepEqual(row.oobEventIds, [OOB_ID])
    assert.equal(row.requiredRole, 'member')
    assert.match(persistedCvss(confirms[0]!)!.vector, /\/PR:L\//)
  })
})
